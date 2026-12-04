package handler

// Generic OpenID Connect login (authorization code + PKCE), offered next to
// Google login. It is configured entirely through OIDC_* environment variables
// and lives in its own file to keep the fork easy to rebase.

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/multica-ai/multica/server/internal/analytics"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/logger"
	obsmetrics "github.com/multica-ai/multica/server/internal/metrics"
	"github.com/multica-ai/multica/server/internal/util"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

const (
	oidcCodeEmailUnverified = "oidc_email_unverified"
	oidcCodeRoleMissing     = "oidc_role_missing"

	oidcDiscoveryTTL = 10 * time.Minute
	oidcFailureTTL   = 30 * time.Second
	oidcJWKSTTL      = 10 * time.Minute
	oidcJWKSMinRetry = time.Minute
)

// oidcHTTPClient bounds each call to the identity provider. Tests replace it.
var oidcHTTPClient = &http.Client{Timeout: 15 * time.Second}

type OIDCLoginRequest struct {
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
	Nonce        string `json:"nonce"`
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
}

// oidcConfigFromEnv returns false unless issuer, client id and secret are set.
func oidcConfigFromEnv() (oidcConfig, bool) {
	c := oidcConfig{
		Issuer:       strings.TrimRight(strings.TrimSpace(os.Getenv("OIDC_ISSUER")), "/"),
		ClientID:     strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID")),
		ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
	}
	return c, c.Issuer != "" && c.ClientID != "" && c.ClientSecret != ""
}

type oidcDiscoveryEntry struct {
	doc     *oidcDiscovery
	err     error
	expires time.Time
}

type oidcJWKSEntry struct {
	keys      map[string]*rsa.PublicKey
	expires   time.Time
	fetchedAt time.Time
}

var (
	oidcCacheMu     sync.Mutex
	oidcDiscoveries = map[string]oidcDiscoveryEntry{}
	oidcJWKSCache   = map[string]oidcJWKSEntry{}
)

func oidcGetJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", rawURL, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// oidcDiscover fetches (and caches) the provider metadata for issuer.
func oidcDiscover(ctx context.Context, issuer string) (*oidcDiscovery, error) {
	now := time.Now()
	oidcCacheMu.Lock()
	if e, ok := oidcDiscoveries[issuer]; ok && now.Before(e.expires) {
		oidcCacheMu.Unlock()
		return e.doc, e.err
	}
	oidcCacheMu.Unlock()

	var doc oidcDiscovery
	err := oidcGetJSON(ctx, issuer+"/.well-known/openid-configuration", &doc)
	if err == nil {
		switch {
		case strings.TrimRight(doc.Issuer, "/") != issuer:
			err = fmt.Errorf("discovery issuer %q does not match OIDC_ISSUER", doc.Issuer)
		case doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "":
			err = errors.New("discovery document is missing required endpoints")
		}
	}
	entry := oidcDiscoveryEntry{doc: &doc, expires: now.Add(oidcDiscoveryTTL)}
	if err != nil {
		entry = oidcDiscoveryEntry{err: err, expires: now.Add(oidcFailureTTL)}
	}
	oidcCacheMu.Lock()
	oidcDiscoveries[issuer] = entry
	oidcCacheMu.Unlock()
	return entry.doc, entry.err
}

func oidcParseJWKS(raw struct {
	Keys []struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}) map[string]*rsa.PublicKey {
	keys := map[string]*rsa.PublicKey{}
	for _, k := range raw.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return keys
}

// oidcSigningKey returns the RSA key with the given kid, refetching the JWKS
// when the cache expired or the kid is unknown (key rotation), at most once a
// minute.
func oidcSigningKey(ctx context.Context, jwksURI, kid string) (*rsa.PublicKey, error) {
	now := time.Now()
	oidcCacheMu.Lock()
	e, ok := oidcJWKSCache[jwksURI]
	oidcCacheMu.Unlock()
	if ok && now.Before(e.expires) {
		if k, found := e.keys[kid]; found {
			return k, nil
		}
		if now.Sub(e.fetchedAt) < oidcJWKSMinRetry {
			return nil, fmt.Errorf("unknown signing key %q", kid)
		}
	}
	var raw struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := oidcGetJSON(ctx, jwksURI, &raw); err != nil {
		return nil, err
	}
	keys := oidcParseJWKS(raw)
	oidcCacheMu.Lock()
	oidcJWKSCache[jwksURI] = oidcJWKSEntry{keys: keys, expires: now.Add(oidcJWKSTTL), fetchedAt: now}
	oidcCacheMu.Unlock()
	if k, found := keys[kid]; found {
		return k, nil
	}
	return nil, fmt.Errorf("unknown signing key %q", kid)
}

// oidcRolesFromClaims reads a string-array claim (default "roles").
func oidcRolesFromClaims(claims jwt.MapClaims) []string {
	name := strings.TrimSpace(os.Getenv("OIDC_ROLES_CLAIM"))
	if name == "" {
		name = "roles"
	}
	var roles []string
	if arr, ok := claims[name].([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok {
				roles = append(roles, s)
			}
		}
	}
	return roles
}

func oidcClaimBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true")
	}
	return false
}

func oidcClaimString(claims jwt.MapClaims, key string) string {
	s, _ := claims[key].(string)
	return strings.TrimSpace(s)
}

// oidcLoginConfig is the public part of the OIDC setup exposed in /api/config.
type oidcLoginConfig struct {
	AuthorizeURL string `json:"authorize_url"`
	ClientID     string `json:"client_id"`
	Label        string `json:"label"`
	Scopes       string `json:"scopes,omitempty"`
}

// publicOIDCLoginConfig returns nil when OIDC is not configured or discovery fails.
func publicOIDCLoginConfig(ctx context.Context) *oidcLoginConfig {
	cfg, ok := oidcConfigFromEnv()
	if !ok {
		return nil
	}
	doc, err := oidcDiscover(ctx, cfg.Issuer)
	if err != nil {
		slog.Warn("oidc discovery failed; hiding OIDC login", "error", err)
		return nil
	}
	label := strings.TrimSpace(os.Getenv("OIDC_LOGIN_LABEL"))
	if label == "" {
		label = "公司账号登录"
	}
	scopes := strings.TrimSpace(os.Getenv("OIDC_SCOPES"))
	if scopes == "" {
		scopes = "openid email profile"
	}
	return &oidcLoginConfig{AuthorizeURL: doc.AuthorizationEndpoint, ClientID: cfg.ClientID, Label: label, Scopes: scopes}
}

func (h *Handler) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	var req OIDCLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Code == "" || req.CodeVerifier == "" || req.Nonce == "" {
		writeError(w, http.StatusBadRequest, "code, code_verifier and nonce are required")
		return
	}
	cfg, ok := oidcConfigFromEnv()
	if !ok {
		writeFeatureDisabled(w, "oidc_login_not_configured", "OIDC login is not configured")
		return
	}
	doc, err := oidcDiscover(r.Context(), cfg.Issuer)
	if err != nil {
		slog.Error("oidc discovery failed", "error", err)
		writeError(w, http.StatusBadGateway, "failed to reach identity provider")
		return
	}
	redirectURI := req.RedirectURI
	if redirectURI == "" {
		redirectURI = os.Getenv("OIDC_REDIRECT_URI")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {req.Code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {req.CodeVerifier},
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
	}
	tokenReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenResp, err := oidcHTTPClient.Do(tokenReq)
	if err != nil {
		slog.Error("oidc token exchange failed", "error", err)
		writeError(w, http.StatusBadGateway, "failed to exchange code with identity provider")
		return
	}
	defer tokenResp.Body.Close()
	tokenBody, err := io.ReadAll(io.LimitReader(tokenResp.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to read identity provider response")
		return
	}
	if tokenResp.StatusCode != http.StatusOK {
		slog.Error("oidc token exchange returned error", "status", tokenResp.StatusCode, "body", string(tokenBody))
		var tokenErr struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(tokenBody, &tokenErr); err == nil &&
			tokenResp.StatusCode == http.StatusBadRequest && tokenErr.Error == "invalid_grant" {
			writeErrorCode(w, http.StatusBadRequest, googleLoginCodeInvalidOAuthCode, "failed to exchange code with identity provider")
			return
		}
		writeError(w, http.StatusBadGateway, "failed to exchange code with identity provider")
		return
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(tokenBody, &tok); err != nil || strings.TrimSpace(tok.IDToken) == "" {
		writeError(w, http.StatusBadGateway, "invalid identity provider token response")
		return
	}

	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(tok.IDToken, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return oidcSigningKey(r.Context(), doc.JWKSURI, kid)
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(cfg.Issuer),
		jwt.WithAudience(cfg.ClientID),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		slog.Warn("oidc id token rejected", append(logger.RequestAttrs(r), "error", err)...)
		writeError(w, http.StatusUnauthorized, "invalid ID token")
		return
	}
	if n, _ := claims["nonce"].(string); n == "" || n != req.Nonce {
		slog.Warn("oidc nonce mismatch", logger.RequestAttrs(r)...)
		writeError(w, http.StatusUnauthorized, "invalid ID token")
		return
	}

	email := strings.ToLower(oidcClaimString(claims, "email"))
	if email == "" {
		writeError(w, http.StatusBadRequest, "the identity provider did not provide an email address for this sign-in")
		return
	}
	if !oidcClaimBool(claims["email_verified"]) {
		writeErrorCode(w, http.StatusForbidden, oidcCodeEmailUnverified, "the email address has not been verified")
		return
	}
	if required := strings.TrimSpace(os.Getenv("OIDC_REQUIRED_ROLE")); required != "" {
		found := false
		for _, role := range oidcRolesFromClaims(claims) {
			if role == required {
				found = true
				break
			}
		}
		if !found {
			writeErrorCode(w, http.StatusForbidden, oidcCodeRoleMissing, "this account does not have access to Multica")
			return
		}
	}

	if auth.IsTemporarilyDisabledUserEmail(email) {
		writeErrorCode(w, http.StatusForbidden, googleLoginCodeAccountDisabled, auth.TemporarilyDisabledUserError)
		return
	}
	user, isNew, err := h.findOrCreateUser(r.Context(), email)
	if err != nil {
		if writeGoogleLoginActionableError(w, err) {
			return
		}
		slog.Warn("login user lookup or creation failed", append(logger.RequestAttrs(r), "error", err, "email", email)...)
		writeError(w, http.StatusInternalServerError, "failed to create user")
		return
	}
	if isNew {
		evt := analytics.Signup(uuidToString(user.ID), user.Email, signupSourceFromRequest(r))
		evt.Properties["auth_method"] = "oidc"
		obsmetrics.RecordEvent(h.Analytics, h.Metrics, evt)
	}

	// Same profile back-fill as Google login: only default names / missing avatars.
	needsUpdate := false
	newName := user.Name
	newAvatar := user.AvatarUrl
	if name := oidcClaimString(claims, "name"); name != "" && user.Name == strings.Split(email, "@")[0] {
		newName = name
		needsUpdate = true
	}
	if picture := oidcClaimString(claims, "picture"); picture != "" && !user.AvatarUrl.Valid {
		newAvatar = pgtype.Text{String: picture, Valid: true}
		needsUpdate = true
	}
	if needsUpdate {
		if updated, err := h.Queries.UpdateUser(r.Context(), db.UpdateUserParams{ID: user.ID, Name: newName, AvatarUrl: newAvatar}); err == nil {
			user = updated
		}
	}

	tokenString, err := h.issueJWT(user)
	if err != nil {
		if writeGoogleLoginActionableError(w, err) {
			return
		}
		slog.Warn("oidc login failed", append(logger.RequestAttrs(r), "error", err, "email", email)...)
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	if target := strings.TrimSpace(os.Getenv("OIDC_DEFAULT_WORKSPACE_ID")); target != "" {
		user, err = h.joinOIDCWorkspace(r.Context(), user, target)
		if err != nil {
			slog.Error("oidc workspace enrollment failed", append(logger.RequestAttrs(r), "error", err, "workspace_id", target)...)
			writeError(w, http.StatusInternalServerError, "failed to join the configured workspace")
			return
		}
	}
	if err := auth.SetAuthCookies(w, tokenString); err != nil {
		slog.Warn("failed to set auth cookies", "error", err)
	}
	if h.CFSigner != nil {
		for _, cookie := range h.CFSigner.SignedCookies(time.Now().Add(72 * time.Hour)) {
			http.SetCookie(w, cookie)
		}
	}
	slog.Info("user logged in via oidc", append(logger.RequestAttrs(r), "user_id", uuidToString(user.ID), "email", user.Email)...)
	writeJSON(w, http.StatusOK, LoginResponse{Token: tokenString, User: h.userToResponse(user)})
}

// joinOIDCWorkspace is only configured for role-gated self-hosted SSO.
// Serialize concurrent sign-ins and keep the workspace role of existing members.
func (h *Handler) joinOIDCWorkspace(ctx context.Context, user db.User, target string) (db.User, error) {
	if strings.TrimSpace(os.Getenv("OIDC_REQUIRED_ROLE")) == "" || h.Entitlements != nil || h.seatCapacityEnabled() {
		return user, errors.New("default workspace requires role-gated self-hosted OIDC")
	}
	workspaceID, err := util.ParseUUID(target)
	if err != nil {
		return user, err
	}
	tx, err := h.TxStarter.Begin(ctx)
	if err != nil {
		return user, err
	}
	defer tx.Rollback(ctx)
	q := h.Queries.WithTx(tx)
	if err := q.LockWorkspaceMemberAdmission(ctx, workspaceID); err != nil {
		return user, err
	}
	_, err = q.GetMemberByUserAndWorkspace(ctx, db.GetMemberByUserAndWorkspaceParams{UserID: user.ID, WorkspaceID: workspaceID})
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = q.CreateMember(ctx, db.CreateMemberParams{UserID: user.ID, WorkspaceID: workspaceID, Role: "member"})
	}
	if err != nil {
		return user, err
	}
	if !user.OnboardedAt.Valid {
		user, err = q.MarkUserOnboarded(ctx, user.ID)
		if err != nil {
			return user, err
		}
	}
	return user, tx.Commit(ctx)
}

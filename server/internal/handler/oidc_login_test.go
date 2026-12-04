package handler

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/multica-ai/multica/server/internal/testutil"
)

// fakeIdP is a minimal OIDC provider: discovery, JWKS and a token endpoint that
// returns an ID token built from the claims the test sets.
type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims func(issuer string) jwt.MapClaims
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 p.srv.URL,
			"authorization_endpoint": p.srv.URL + "/auth",
			"token_endpoint":         p.srv.URL + "/token",
			"jwks_uri":               p.srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "kid": "k1", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostForm.Get("code_verifier") == "" || r.PostForm.Get("client_secret") != "idp-secret" {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, p.claims(p.srv.URL))
		tok.Header["kid"] = "k1"
		signed, err := tok.SignedString(key)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "access_token": "x"})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func oidcTestSetup(t *testing.T, p *fakeIdP, required string) {
	t.Helper()
	t.Setenv("OIDC_ISSUER", p.srv.URL)
	t.Setenv("OIDC_CLIENT_ID", "multica-web")
	t.Setenv("OIDC_CLIENT_SECRET", "idp-secret")
	t.Setenv("OIDC_REQUIRED_ROLE", required)
	t.Setenv("OIDC_ROLES_CLAIM", "")
	oidcCacheMu.Lock()
	oidcDiscoveries = map[string]oidcDiscoveryEntry{}
	oidcJWKSCache = map[string]oidcJWKSEntry{}
	oidcCacheMu.Unlock()
	old := oidcHTTPClient
	oidcHTTPClient = p.srv.Client()
	t.Cleanup(func() { oidcHTTPClient = old })
}

func baseClaims(issuer, email string) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": issuer, "aud": "multica-web", "sub": "u1",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"nonce": "n-1", "email": email, "email_verified": true,
		"name": "Test User", "roles": []string{"multica_user"},
	}
}

func callOIDC(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"code":"c","redirect_uri":"http://localhost/auth/callback","code_verifier":"v","nonce":"n-1"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/oidc", strings.NewReader(body))
	rec := httptest.NewRecorder()
	testHandler.OIDCLogin(rec, req)
	return rec
}

func TestOIDCLoginRejections(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(c jwt.MapClaims)
		wantCode int
		wantBody string
	}{
		{"unverified email", func(c jwt.MapClaims) { c["email_verified"] = false }, http.StatusForbidden, oidcCodeEmailUnverified},
		{"missing role", func(c jwt.MapClaims) { c["roles"] = []string{"other"} }, http.StatusForbidden, oidcCodeRoleMissing},
		{"bad nonce", func(c jwt.MapClaims) { c["nonce"] = "other" }, http.StatusUnauthorized, ""},
		{"bad audience", func(c jwt.MapClaims) { c["aud"] = "someone-else" }, http.StatusUnauthorized, ""},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, http.StatusUnauthorized, ""},
		{"bad issuer", func(c jwt.MapClaims) { c["iss"] = "https://evil.example" }, http.StatusUnauthorized, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newFakeIdP(t)
			oidcTestSetup(t, p, "multica_user")
			p.claims = func(iss string) jwt.MapClaims {
				c := baseClaims(iss, "reject@example.com")
				tc.mutate(c)
				return c
			}
			rec := callOIDC(t)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("body %q does not contain %q", rec.Body.String(), tc.wantBody)
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Fatal("rejected login must not set cookies")
			}
		})
	}
}

func TestOIDCLoginSuccess(t *testing.T) {
	p := newFakeIdP(t)
	oidcTestSetup(t, p, "multica_user")
	email := fmt.Sprintf("oidc-ok-%d@example.com", time.Now().UnixNano())
	p.claims = func(iss string) jwt.MapClaims { return baseClaims(iss, strings.ToUpper(email)) }
	dbfx.Cleanup(t, `DELETE FROM "user" WHERE email = $1`, email)
	rec := callOIDC(t)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body.String())
	}
	var login LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if login.Token == "" || login.User.Email != email {
		t.Fatalf("unexpected login response: %+v", login.User)
	}
}

func TestPublicOIDCLoginConfig(t *testing.T) {
	p := newFakeIdP(t)
	oidcTestSetup(t, p, "")
	t.Setenv("OIDC_LOGIN_LABEL", "")
	cfg := publicOIDCLoginConfig(t.Context())
	if cfg == nil || cfg.AuthorizeURL != p.srv.URL+"/auth" || cfg.ClientID != "multica-web" || cfg.Label == "" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	t.Setenv("OIDC_CLIENT_SECRET", "")
	if publicOIDCLoginConfig(t.Context()) != nil {
		t.Fatal("config must be hidden when the client secret is missing")
	}
}

func TestOIDCDefaultWorkspace(t *testing.T) {
	p := newFakeIdP(t)
	oidcTestSetup(t, p, "multica_user")
	suffix := time.Now().UnixNano()
	ws := dbfx.Insert(t, "workspace", testutil.Cols{"name": "SSO enrollment", "slug": fmt.Sprintf("sso-enroll-%d", suffix)})
	t.Setenv("OIDC_DEFAULT_WORKSPACE_ID", ws)
	email := fmt.Sprintf("sso-enroll-%d@example.com", suffix)
	dbfx.Cleanup(t, `DELETE FROM "user" WHERE email=$1`, email)
	p.claims = func(iss string) jwt.MapClaims { return baseClaims(iss, email) }
	for _, role := range []string{"member", "owner"} {
		if role == "owner" {
			dbfx.Exec(t, `UPDATE member SET role='owner' WHERE workspace_id=$1`, ws)
		}
		rec := callOIDC(t)
		if rec.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
		}
		if n := dbfx.Count(t, `SELECT count(*) FROM member m JOIN "user" u ON u.id=m.user_id WHERE m.workspace_id=$1 AND m.role=$2 AND u.email=$3 AND u.onboarded_at IS NOT NULL`, ws, role, email); n != 1 {
			t.Fatalf("expected one onboarded %s, got %d", role, n)
		}
	}
	denied := fmt.Sprintf("sso-denied-%d@example.com", suffix)
	p.claims = func(iss string) jwt.MapClaims { c := baseClaims(iss, denied); c["roles"] = []string{}; return c }
	if rec := callOIDC(t); rec.Code != http.StatusForbidden {
		t.Fatalf("missing role returned %d", rec.Code)
	}
	p.claims = func(iss string) jwt.MapClaims { c := baseClaims(iss, denied); c["email_verified"] = false; return c }
	if rec := callOIDC(t); rec.Code != http.StatusForbidden {
		t.Fatalf("unverified email returned %d", rec.Code)
	}
	if n := dbfx.Count(t, `SELECT count(*) FROM member WHERE workspace_id=$1`, ws); n != 1 {
		t.Fatalf("unexpected membership count: %d", n)
	}
}

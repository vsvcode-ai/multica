// Generic OIDC login (authorization code + PKCE). Mirrors google-oauth-state.ts:
// the opaque `state` goes into the authorize URL, while the nonce, PKCE verifier
// and the post-login destination stay in this tab's sessionStorage.

export interface OidcOAuthStateMetadata {
  next?: string;
  cliCallback?: string;
  cliState?: string;
}

export interface StoredOidcOAuthState extends OidcOAuthStateMetadata {
  state: string;
  nonce: string;
  codeVerifier: string;
  createdAt: number;
}

const STORAGE_KEY = "multica_oidc_oauth_states";
const MAX_PENDING_STATES = 5;
export const OIDC_OAUTH_STATE_TTL_MS = 15 * 60 * 1000;

function defaultStorage(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

function base64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomToken(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isStoredState(value: unknown): value is StoredOidcOAuthState {
  if (!value || typeof value !== "object") return false;
  const c = value as Record<string, unknown>;
  if (typeof c.state !== "string" || c.state.length === 0) return false;
  if (typeof c.nonce !== "string" || c.nonce.length === 0) return false;
  if (typeof c.codeVerifier !== "string" || c.codeVerifier.length === 0) return false;
  if (typeof c.createdAt !== "number" || !Number.isFinite(c.createdAt)) return false;
  if (c.next !== undefined && typeof c.next !== "string") return false;
  if (c.cliCallback !== undefined && typeof c.cliCallback !== "string") return false;
  if (c.cliState !== undefined && typeof c.cliState !== "string") return false;
  return true;
}

function readValidEntries(storage: Storage, now: number): StoredOidcOAuthState[] {
  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (entry): entry is StoredOidcOAuthState =>
        isStoredState(entry) &&
        now - entry.createdAt >= 0 &&
        now - entry.createdAt <= OIDC_OAUTH_STATE_TTL_MS,
    );
  } catch {
    return [];
  }
}

function writeEntries(storage: Storage, entries: StoredOidcOAuthState[]): void {
  try {
    if (entries.length === 0) {
      storage.removeItem(STORAGE_KEY);
    } else {
      storage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(-MAX_PENDING_STATES)));
    }
  } catch {
    // Storage full or unavailable
  }
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return base64Url(new Uint8Array(digest));
}

export interface OidcAuthorizeConfig {
  authorizeUrl: string;
  clientId: string;
  scopes?: string;
}

/**
 * Create state, nonce and a PKCE verifier, persist them in sessionStorage and
 * return the full authorize URL to redirect the browser to.
 */
export async function startOidcAuthorization(
  config: OidcAuthorizeConfig,
  redirectUri: string,
  metadata: OidcOAuthStateMetadata = {},
  options?: { now?: number; storage?: Storage | null },
): Promise<string> {
  const storage = options?.storage !== undefined ? options.storage : defaultStorage();
  const now = options?.now ?? Date.now();
  const entry: StoredOidcOAuthState = {
    state: randomToken(24),
    nonce: randomToken(24),
    codeVerifier: randomToken(48),
    createdAt: now,
    ...(metadata.next !== undefined ? { next: metadata.next } : {}),
    ...(metadata.cliCallback !== undefined ? { cliCallback: metadata.cliCallback } : {}),
    ...(metadata.cliState !== undefined ? { cliState: metadata.cliState } : {}),
  };
  if (storage) {
    writeEntries(storage, [...readValidEntries(storage, now), entry]);
  }
  const url = new URL(config.authorizeUrl);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", config.scopes || "openid email profile");
  url.searchParams.set("state", entry.state);
  url.searchParams.set("nonce", entry.nonce);
  url.searchParams.set("code_challenge", await pkceChallenge(entry.codeVerifier));
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

/** Non-destructively look up an unexpired OIDC state bound to this tab. */
export function peekOidcOAuthState(
  state: string | null | undefined,
  options?: { now?: number; storage?: Storage | null },
): StoredOidcOAuthState | null {
  if (!state) return null;
  const storage = options?.storage !== undefined ? options.storage : defaultStorage();
  if (!storage) return null;
  const entries = readValidEntries(storage, options?.now ?? Date.now());
  return entries.find((entry) => constantTimeEqual(entry.state, state)) ?? null;
}

/** Verify and consume (single-use) an OIDC state from sessionStorage. */
export function consumeOidcOAuthState(
  state: string | null | undefined,
  options?: { now?: number; storage?: Storage | null },
): StoredOidcOAuthState | null {
  if (!state) return null;
  const storage = options?.storage !== undefined ? options.storage : defaultStorage();
  if (!storage) return null;
  const entries = readValidEntries(storage, options?.now ?? Date.now());
  const idx = entries.findIndex((entry) => constantTimeEqual(entry.state, state));
  if (idx === -1) {
    writeEntries(storage, entries);
    return null;
  }
  const matched = entries[idx]!;
  writeEntries(storage, entries.filter((_, i) => i !== idx));
  return matched;
}

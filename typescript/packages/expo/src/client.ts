/**
 * KlavoExpoClient — OAuth 2.1 PKCE S256 client for Expo / React Native.
 *
 * - Generates PKCE S256, state, and nonce via `expo-crypto` on React Native/Hermes
 *   (with Web Crypto fallback for Node/web test environments; zero Node Buffer dependency).
 * - Validates `state`, RFC 9207 `iss`, and `id_token` `nonce` on callback redirects.
 * - Serializes both token refreshes and `switchOrganization` via a single-flight mutex.
 * - Persists sessions via ChunkedExpoSecureStore (<= 1800 UTF-8 bytes per chunk).
 */

import {
  captureAttributionFromUrl,
  decodeJwtPayloadUnsafe,
  extractActorClaim,
  type KlavoAttributionParams,
  type KlavoMembership,
  type KlavoOrgMember,
  type KlavoOrgRole,
  type KlavoOrgSummary,
} from "@klavo-io/js";
import { ChunkedExpoSecureStore, type ExpoSecureStoreLike, type KlavoExpoSession } from "./storage.js";

export interface ExpoWebBrowserLike {
  openAuthSessionAsync(
    url: string,
    redirectUrl: string
  ): Promise<{ type: "success"; url: string } | { type: "cancel" | "dismiss" | "locked" }>;
}

export interface KlavoExpoClientConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
  postLogoutRedirectUri?: string;
  scope?: string;
  resource?: string;
  secureStore: ExpoSecureStoreLike;
  webBrowser?: ExpoWebBrowserLike;
  storageKeyPrefix?: string;
  fetchImpl?: typeof fetch;
}

const REFRESH_BUFFER_MS = 30_000;
const ORG_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function assertValidOrgSlug(orgSlug: string): string {
  if (!ORG_SLUG_RE.test(orgSlug)) {
    throw new Error(`Invalid organization identifier '${orgSlug}'.`);
  }
  return orgSlug;
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** Pure-JS RFC 4648 base64url encoder (Hermes/React Native safe, zero Buffer dependency). */
function bytesToBase64Url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_CHARS[b0 >> 2];
    out += B64_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (i + 1 < bytes.length) out += B64_CHARS[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (i + 2 < bytes.length) out += B64_CHARS[b2 & 0x3f];
  }
  return out.replace(/\+/g, "-").replace(/\//g, "_");
}

function base64ToBase64Url(b64: string): string {
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface ExpoCryptoModule {
  getRandomBytesAsync?: (byteCount: number) => Promise<Uint8Array>;
  getRandomBytes?: (byteCount: number) => Uint8Array;
  digestStringAsync?: (
    algorithm: string,
    data: string,
    options?: { encoding?: string }
  ) => Promise<string>;
  CryptoDigestAlgorithm?: { SHA256: string };
  CryptoEncoding?: { BASE64: string };
}

let cachedExpoCrypto: ExpoCryptoModule | null | undefined;

async function loadExpoCrypto(): Promise<ExpoCryptoModule | null> {
  if (cachedExpoCrypto !== undefined) return cachedExpoCrypto;
  try {
    // Static literal specifier lets Metro bundle `expo-crypto` while Node/Vitest falls back cleanly.
    cachedExpoCrypto = (await import("expo-crypto")) as ExpoCryptoModule;
  } catch {
    cachedExpoCrypto = null;
  }
  return cachedExpoCrypto;
}

async function generateRandomBytes(byteLength: number): Promise<Uint8Array> {
  const expoCrypto = await loadExpoCrypto();
  if (expoCrypto?.getRandomBytesAsync) {
    return new Uint8Array(await expoCrypto.getRandomBytesAsync(byteLength));
  }
  if (expoCrypto?.getRandomBytes) {
    return new Uint8Array(expoCrypto.getRandomBytes(byteLength));
  }
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

async function sha256Base64Url(input: string): Promise<string> {
  const expoCrypto = await loadExpoCrypto();
  if (expoCrypto?.digestStringAsync && expoCrypto.CryptoDigestAlgorithm?.SHA256) {
    const digest = await expoCrypto.digestStringAsync(
      expoCrypto.CryptoDigestAlgorithm.SHA256,
      input,
      { encoding: expoCrypto.CryptoEncoding?.BASE64 ?? "base64" }
    );
    return base64ToBase64Url(digest);
  }
  const encoded = new TextEncoder().encode(input);
  const hash = await globalThis.crypto.subtle.digest("SHA-256", encoded);
  return bytesToBase64Url(new Uint8Array(hash));
}

async function randomUrlSafe(byteLength = 24): Promise<string> {
  return bytesToBase64Url(await generateRandomBytes(byteLength));
}

async function generateExpoPkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = await randomUrlSafe(48);
  const challenge = await sha256Base64Url(verifier);
  return { verifier, challenge };
}

export class KlavoExpoClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly postLogoutRedirectUri?: string;
  readonly scope: string;
  readonly resource?: string;
  readonly storage: ChunkedExpoSecureStore;
  private readonly webBrowser?: ExpoWebBrowserLike;
  private readonly fetchFn: typeof fetch;
  private inFlightRefresh: Promise<string> | null = null;
  private cachedSession: KlavoExpoSession | null = null;
  private listeners = new Set<(session: KlavoExpoSession | null) => void>();

  constructor(config: KlavoExpoClientConfig) {
    this.issuer = config.issuer.replace(/\/+$/, "");
    this.clientId = config.clientId;
    this.redirectUri = config.redirectUri;
    this.postLogoutRedirectUri = config.postLogoutRedirectUri;
    this.scope = config.scope ?? "openid profile email organizations offline_access";
    this.resource = config.resource;
    this.storage = new ChunkedExpoSecureStore(config.secureStore, config.storageKeyPrefix ?? `klavo_${config.clientId}`);
    this.webBrowser = config.webBrowser;
    this.fetchFn = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  onAuthStateChange(listener: (session: KlavoExpoSession | null) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notify(session: KlavoExpoSession | null): void {
    this.cachedSession = session;
    for (const listener of this.listeners) listener(session);
  }

  async hydrate(): Promise<KlavoExpoSession | null> {
    const loaded = await this.storage.load();
    this.notify(loaded);
    return loaded;
  }

  getCachedSession(): KlavoExpoSession | null {
    return this.cachedSession;
  }

  private toSession(data: Record<string, unknown>, prevRefresh?: string): KlavoExpoSession {
    const accessToken = String(data.access_token ?? "");
    const idToken = typeof data.id_token === "string" ? data.id_token : undefined;
    const expiresIn = Number(data.expires_in ?? 3600);
    const accessClaims = decodeJwtPayloadUnsafe(accessToken);
    const idClaims = idToken ? decodeJwtPayloadUnsafe(idToken) : {};
    const merged = { ...idClaims, ...accessClaims };
    const orgRoles = Array.isArray(accessClaims.org_roles)
      ? accessClaims.org_roles.map(String)
      : typeof accessClaims.org_role === "string"
        ? [accessClaims.org_role]
        : [];
    const orgPermissions = Array.isArray(accessClaims.org_permissions)
      ? accessClaims.org_permissions.map(String)
      : [];
    const actor = extractActorClaim(accessClaims) ?? undefined;
    const sub = typeof merged.sub === "string" ? merged.sub : "";

    return {
      accessToken,
      refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : prevRefresh,
      expiresAt: Date.now() + expiresIn * 1000,
      scope: typeof data.scope === "string" ? data.scope : this.scope,
      user: sub
        ? {
            sub,
            email: typeof merged.email === "string" ? merged.email : undefined,
            name: typeof merged.name === "string" ? merged.name : undefined,
          }
        : undefined,
      orgId: typeof accessClaims.org_id === "string" ? accessClaims.org_id : undefined,
      orgSlug: typeof accessClaims.org_slug === "string" ? accessClaims.org_slug : undefined,
      orgName: typeof accessClaims.org_name === "string" ? accessClaims.org_name : undefined,
      orgRole: typeof accessClaims.org_role === "string" ? accessClaims.org_role : undefined,
      orgRoles,
      orgPermissions,
      actor,
    };
  }

  async prepareAuthRequest(options?: {
    prompt?: "login" | "create";
    organization?: string;
    connection?: string;
    loginHint?: string;
    attribution?: KlavoAttributionParams;
  }): Promise<{
    authorizeUrl: string;
    state: string;
    nonce: string;
    verifier: string;
  }> {
    const { verifier, challenge } = await generateExpoPkcePair();
    const state = await randomUrlSafe(18);
    const nonce = await randomUrlSafe(18);
    const url = new URL(`${this.issuer}/oidc/authorize`);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", this.redirectUri);
    url.searchParams.set("scope", this.scope);
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    if (this.resource) url.searchParams.set("resource", this.resource);
    if (options?.prompt) url.searchParams.set("prompt", options.prompt);
    if (options?.organization) url.searchParams.set("organization", assertValidOrgSlug(options.organization));
    if (options?.connection) url.searchParams.set("connection", options.connection);
    if (options?.loginHint) url.searchParams.set("login_hint", options.loginHint);
    if (options?.attribution) {
      for (const [k, v] of Object.entries(options.attribution)) {
        if (typeof v === "string" && v.trim() && v.trim().length <= 128) {
          url.searchParams.set(k, v.trim());
        }
      }
    }
    return { authorizeUrl: url.toString(), state, nonce, verifier };
  }

  async handleRedirectCallback(params: {
    callbackUrl: string;
    expectedState: string;
    codeVerifier: string;
    expectedNonce?: string;
  }): Promise<KlavoExpoSession> {
    const url = new URL(params.callbackUrl);
    const iss = url.searchParams.get("iss");
    if (!iss || iss.replace(/\/+$/, "") !== this.issuer) {
      throw new Error(`Invalid or missing RFC 9207 iss parameter: expected '${this.issuer}'.`);
    }
    const state = url.searchParams.get("state");
    if (!state || !constantTimeEqual(state, params.expectedState)) {
      throw new Error("OAuth state mismatch.");
    }
    const error = url.searchParams.get("error");
    if (error) {
      throw new Error(url.searchParams.get("error_description") ?? error);
    }
    const code = url.searchParams.get("code");
    if (!code) throw new Error("Missing authorization code in callback URL.");

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri,
      client_id: this.clientId,
      code_verifier: params.codeVerifier,
    });
    if (this.resource) body.set("resource", this.resource);

    const resp = await this.fetchFn(`${this.issuer}/oidc/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    const data = (await resp.json()) as Record<string, unknown>;
    if (!resp.ok) {
      throw new Error(String(data.error_description ?? data.error ?? `HTTP ${resp.status}`));
    }
    const effectiveScopes = this.scope.split(/\s+/).filter(Boolean);
    if (params.expectedNonce && effectiveScopes.includes("openid")) {
      if (typeof data.id_token !== "string" || !data.id_token) {
        throw new Error("Missing id_token in authorization_code response (required for OIDC nonce verification).");
      }
      const idClaims = decodeJwtPayloadUnsafe(data.id_token);
      if (typeof idClaims.nonce !== "string" || !constantTimeEqual(idClaims.nonce, params.expectedNonce)) {
        throw new Error("OIDC id_token nonce mismatch.");
      }
    } else if (params.expectedNonce && typeof data.id_token === "string") {
      const idClaims = decodeJwtPayloadUnsafe(data.id_token);
      if (typeof idClaims.nonce !== "string" || !constantTimeEqual(idClaims.nonce, params.expectedNonce)) {
        throw new Error("OIDC id_token nonce mismatch.");
      }
    }
    const session = this.toSession(data);
    await this.storage.save(session);
    this.notify(session);
    return session;
  }

  async signIn(options?: {
    prompt?: "login" | "create";
    organization?: string;
    connection?: string;
    loginHint?: string;
    attribution?: KlavoAttributionParams;
  }): Promise<KlavoExpoSession | null> {
    if (!this.webBrowser) {
      throw new Error("webBrowser adapter is required for interactive signIn().");
    }
    const req = await this.prepareAuthRequest(options);
    const res = await this.webBrowser.openAuthSessionAsync(req.authorizeUrl, this.redirectUri);
    if (res.type !== "success") return null;
    return this.handleRedirectCallback({
      callbackUrl: res.url,
      expectedState: req.state,
      codeVerifier: req.verifier,
      expectedNonce: req.nonce,
    });
  }

  signUp(options?: { organization?: string; attribution?: KlavoAttributionParams }): Promise<KlavoExpoSession | null> {
    return this.signIn({ prompt: "create", organization: options?.organization, attribution: options?.attribution });
  }

  private async doRefresh(organization?: string): Promise<string> {
    const current = this.cachedSession ?? (await this.storage.load());
    if (!current?.refreshToken) {
      throw new Error("No refresh token available. Please sign in again.");
    }
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: current.refreshToken,
      client_id: this.clientId,
    });
    if (this.resource) body.set("resource", this.resource);
    if (organization) body.set("organization", assertValidOrgSlug(organization));

    const resp = await this.fetchFn(`${this.issuer}/oidc/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    const data = (await resp.json()) as Record<string, unknown>;
    if (!resp.ok) {
      if (organization) {
        throw new Error(String(data.error_description ?? data.error ?? `HTTP ${resp.status}`));
      }
      const oauthError = String(data.error ?? "");
      if (
        oauthError === "invalid_grant" ||
        oauthError === "invalid_client" ||
        oauthError === "unauthorized_client"
      ) {
        await this.storage.clear();
        this.notify(null);
      }
      throw new Error(String(data.error_description ?? data.error ?? `HTTP ${resp.status}`));
    }

    const updated = this.toSession(data, current.refreshToken);
    await this.storage.save(updated);
    this.notify(updated);
    return updated.accessToken;
  }

  /** Return a fresh access token, serializing concurrent refreshes and org switches via a single mutex. */
  async getAccessToken(options?: { forceRefresh?: boolean; organization?: string }): Promise<string> {
    if (options?.organization) {
      assertValidOrgSlug(options.organization);
      // Wait for any in-flight refresh before executing the org-switch refresh
      while (this.inFlightRefresh) {
        try {
          await this.inFlightRefresh;
        } catch {
          // Ignore prior failure and proceed using persisted refresh token if any
        }
      }
      const run = this.doRefresh(options.organization).finally(() => {
        if (this.inFlightRefresh === run) this.inFlightRefresh = null;
      });
      this.inFlightRefresh = run;
      return run;
    }
    const cached = this.cachedSession ?? (await this.storage.load());
    if (
      !options?.forceRefresh &&
      cached?.accessToken &&
      cached.expiresAt - REFRESH_BUFFER_MS > Date.now()
    ) {
      return cached.accessToken;
    }
    if (!this.inFlightRefresh) {
      const run = this.doRefresh().finally(() => {
        if (this.inFlightRefresh === run) this.inFlightRefresh = null;
      });
      this.inFlightRefresh = run;
    }
    return this.inFlightRefresh;
  }

  async switchOrganization(organization: string): Promise<KlavoExpoSession> {
    assertValidOrgSlug(organization);
    await this.getAccessToken({ organization });
    const session = this.cachedSession;
    if (!session) throw new Error("Organization switch returned no session.");
    return session;
  }

  async signOut(): Promise<void> {
    while (this.inFlightRefresh) {
      try {
        await this.inFlightRefresh;
      } catch {
        // Proceed with local wipe
      }
    }
    const current = this.cachedSession ?? (await this.storage.load());
    if (current?.refreshToken) {
      try {
        await this.fetchFn(`${this.issuer}/oidc/revoke`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            token: current.refreshToken,
            client_id: this.clientId,
          }),
        });
      } catch {
        // Best-effort revocation; local session is always wiped.
      }
    }
    await this.storage.clear();
    this.notify(null);
  }

  private async orgRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
    if (!path.startsWith("/") || path.startsWith("//")) {
      throw new Error("API path must start with a single '/'.");
    }
    const token = await this.getAccessToken();
    const resp = await this.fetchFn(`${this.issuer}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const parsed = (await resp.json()) as Record<string, unknown>;
    if (!resp.ok) {
      throw new Error(String(parsed.error_description ?? parsed.error ?? `HTTP ${resp.status}`));
    }
    return parsed as T;
  }

  getAccountPortalUrl(options?: { returnTo?: string }): string {
    const url = new URL(`${this.issuer}/flows/account/`);
    if (this.clientId) url.searchParams.set("client_id", this.clientId);
    if (options?.returnTo) url.searchParams.set("return_to", options.returnTo);
    return url.toString();
  }

  getOrgPortalUrl(options?: { orgSlug?: string; returnTo?: string }): string {
    const safeSlug = options?.orgSlug !== undefined ? assertValidOrgSlug(options.orgSlug) : undefined;
    const base = safeSlug
      ? `${this.issuer}/flows/org/${encodeURIComponent(safeSlug)}/`
      : `${this.issuer}/flows/org/`;
    const url = new URL(base);
    if (this.clientId) url.searchParams.set("client_id", this.clientId);
    if (options?.returnTo) url.searchParams.set("return_to", options.returnTo);
    return url.toString();
  }

  listMemberships(): Promise<{ memberships: KlavoMembership[] }> {
    return this.orgRequest("GET", "/oidc/org/memberships");
  }

  getCurrentOrg(): Promise<{ organization: KlavoOrgSummary; membership: Record<string, unknown> }> {
    return this.orgRequest("GET", "/oidc/org/current");
  }

  listMembers(): Promise<{ members: KlavoOrgMember[] }> {
    return this.orgRequest("GET", "/oidc/org/members");
  }

  listRoles(): Promise<{ roles: KlavoOrgRole[] }> {
    return this.orgRequest("GET", "/oidc/org/roles");
  }
}

export { captureAttributionFromUrl, type KlavoAttributionParams };

/**
 * @klavo-io/js — Zero-dependency Browser OIDC PKCE S256 SDK for Klavo.
 *
 * Includes:
 * - Cross-tab single-flight refresh lock (navigator.locks + 15s TTL localStorage CAS fallback)
 * - Mandatory post-lock cache re-check so concurrent tabs fire only 1 POST /oidc/token
 * - BroadcastChannel cross-tab token sync
 * - Zero-redirect switchOrganization() via POST /oidc/token (grant_type=refresh_token + organization)
 * - Typed Bearer-authenticated /oidc/org/* self-service client
 */

export interface KlavoAttributionParams {
  utm_source?: string;
  utm_medium?: string;
  utm_campaign?: string;
  utm_term?: string;
  utm_content?: string;
  referrer_host?: string;
  ph_distinct_id?: string;
  ga_client_id?: string;
}

const ATTRIBUTION_PARAM_KEYS: Array<keyof KlavoAttributionParams> = [
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "referrer_host",
  "ph_distinct_id",
  "ga_client_id",
];

const ILLEGAL_PH_DISTINCT_IDS = new Set([
  "anonymous",
  "guest",
  "null",
  "undefined",
  "none",
  "true",
  "false",
  "0",
]);

const ORG_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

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

/** Extract sanitized first-touch attribution & analytics stitching IDs from a URL. */
export function captureAttributionFromUrl(
  rawUrl?: string,
  extra?: Partial<KlavoAttributionParams>
): KlavoAttributionParams {
  const out: KlavoAttributionParams = {};
  const target = rawUrl ?? (typeof window !== "undefined" ? window.location.href : undefined);
  if (target) {
    try {
      const parsed = new URL(target);
      for (const key of ATTRIBUTION_PARAM_KEYS) {
        const val = parsed.searchParams.get(key)?.trim();
        if (!val) continue;
        if (val.length > 128 || /[\x00-\x1f\x7f]/.test(val)) continue;
        if (key === "ph_distinct_id" && ILLEGAL_PH_DISTINCT_IDS.has(val.toLowerCase())) continue;
        out[key] = val;
      }
    } catch {
      // Ignore malformed URLs
    }
  }
  if (extra) {
    for (const key of ATTRIBUTION_PARAM_KEYS) {
      const val = extra[key]?.trim();
      if (!val || val.length > 128 || /[\x00-\x1f\x7f]/.test(val)) continue;
      if (key === "ph_distinct_id" && ILLEGAL_PH_DISTINCT_IDS.has(val.toLowerCase())) continue;
      out[key] = val;
    }
  }
  return out;
}

export interface KlavoClientConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
  postLogoutRedirectUri?: string;
  scope?: string;
  resource?: string;
  storage?: Storage;
  fetchImpl?: typeof fetch;
  /** Override lock TTL for tests (default 15_000 ms). */
  lockTtlMs?: number;
}

export interface KlavoTokenSet {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number; // epoch ms
  scope?: string;
  tokenType?: string;
  /** Compact user claims extracted from id_token/at+jwt without persisting raw id_token redundantly. */
  claims?: Record<string, unknown>;
}

export interface KlavoOrgSummary {
  id: string;
  slug: string;
  name: string;
  require_mfa: boolean;
  allow_custom_roles: boolean;
  logo_url?: string;
}

export interface KlavoMembership {
  id: string;
  organization: KlavoOrgSummary;
  role: string;
  roles: string[];
  max_rank: number;
}

export interface KlavoOrgMember {
  id: string;
  user_id: string;
  email: string;
  first_name: string;
  last_name: string;
  status: "active" | "suspended";
  role: { id: string; key: string; name: string };
  additional_roles: Array<{ id: string; key: string; name: string }>;
  roles: string[];
  max_rank: number;
  permissions: string[];
  permissions_truncated: boolean;
  has_mfa_enabled: boolean;
}

export interface KlavoOrgRole {
  id: string;
  key: string;
  name: string;
  description: string;
  permissions: string[];
  is_system: boolean;
}

export interface KlavoOrgInvitation {
  id: string;
  email: string;
  role_id: string;
  role_key: string;
  role_name: string;
  status: string;
  expires_at: string;
  created_at: string;
}

interface RefreshLockRecord {
  ownerNonce: string;
  expiresAt: number;
}

const DEFAULT_LOCK_TTL_MS = 15_000;
const REFRESH_BUFFER_MS = 30_000;

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 =
    typeof btoa === "function"
      ? btoa(binary)
      : Buffer.from(bytes).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecodeToString(value: string): string {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }
  return Buffer.from(padded, "base64").toString("utf8");
}

function randomToken(byteLength = 32): string {
  const buf = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

export async function generatePkcePair(verifierOverride?: string): Promise<{ verifier: string; challenge: string }> {
  const verifier = verifierOverride ?? randomToken(48);
  const encoded = new TextEncoder().encode(verifier);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", encoded);
  return {
    verifier,
    challenge: base64UrlEncode(new Uint8Array(digest)),
  };
}

export function decodeJwtPayloadUnsafe(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3) return {};
  try {
    const parsed = JSON.parse(base64UrlDecodeToString(parts[1]));
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

export interface KlavoActorClaim {
  sub: string;
  agentSlug?: string;
  clientId?: string;
}

export function extractActorClaim(tokenOrClaims: string | Record<string, unknown>): KlavoActorClaim | null {
  const claims = typeof tokenOrClaims === "string" ? decodeJwtPayloadUnsafe(tokenOrClaims) : tokenOrClaims;
  const raw = claims.act;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (typeof rec.sub !== "string" || !rec.sub) return null;
  return {
    sub: rec.sub,
    agentSlug: typeof rec.agent_slug === "string" ? rec.agent_slug : undefined,
    clientId: typeof rec.client_id === "string" ? rec.client_id : undefined,
  };
}

export interface DeviceAuthorizationResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete?: string;
  expires_in: number;
  interval: number;
}

export async function startDeviceAuthorization(options: {
  issuer: string;
  clientId: string;
  scope?: string;
  resource?: string;
  fetchImpl?: typeof fetch;
}): Promise<DeviceAuthorizationResponse> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const body = new URLSearchParams({
    client_id: options.clientId,
    scope: options.scope ?? "openid profile email organizations offline_access",
  });
  if (options.resource) body.set("resource", options.resource);
  const resp = await fetchFn(`${options.issuer.replace(/\/+$/, "")}/oidc/device_authorization`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  const data = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(String(data.error_description ?? data.error ?? `HTTP ${resp.status}`));
  }
  return data as unknown as DeviceAuthorizationResponse;
}

export async function pollDeviceToken(options: {
  issuer: string;
  clientId: string;
  deviceCode: string;
  intervalSeconds?: number;
  expiresInSeconds?: number;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
}): Promise<Record<string, unknown>> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const sleep = options.sleepImpl ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  let interval = Math.max(1, options.intervalSeconds ?? 5);
  const deadline = Date.now() + (options.expiresInSeconds ?? 600) * 1000;

  while (Date.now() < deadline) {
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: options.deviceCode,
      client_id: options.clientId,
    });
    const resp = await fetchFn(`${options.issuer.replace(/\/+$/, "")}/oidc/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    const data = (await resp.json()) as Record<string, unknown>;
    if (resp.ok) return data;
    const err = String(data.error ?? "");
    if (err === "authorization_pending") {
      await sleep(interval * 1000);
      continue;
    }
    if (err === "slow_down") {
      interval += 5;
      await sleep(interval * 1000);
      continue;
    }
    throw new Error(String(data.error_description ?? err ?? `HTTP ${resp.status}`));
  }
  throw new Error("expired_token");
}

export class KlavoClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly postLogoutRedirectUri?: string;
  readonly scope: string;
  readonly resource?: string;
  private readonly storage?: Storage;
  private readonly fetchFn: typeof fetch;
  private readonly lockTtlMs: number;
  private readonly tokenKey: string;
  private readonly pkceKey: string;
  private readonly lockKey: string;
  private readonly channelName: string;
  private channel?: BroadcastChannel;
  private listeners = new Set<(tokens: KlavoTokenSet | null) => void>();

  constructor(config: KlavoClientConfig) {
    this.issuer = config.issuer.replace(/\/+$/, "");
    this.clientId = config.clientId;
    this.redirectUri = config.redirectUri;
    this.postLogoutRedirectUri = config.postLogoutRedirectUri;
    this.scope = config.scope ?? "openid profile email organizations offline_access";
    this.resource = config.resource;
    this.storage =
      config.storage ??
      (typeof window !== "undefined" ? window.localStorage : undefined);
    this.fetchFn = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.lockTtlMs = config.lockTtlMs ?? DEFAULT_LOCK_TTL_MS;
    this.tokenKey = `klavo_tokens_${this.clientId}`;
    this.pkceKey = `klavo_pkce_${this.clientId}`;
    this.lockKey = `klavo_refresh_lock_${this.clientId}`;
    this.channelName = `klavo_auth_${this.clientId}`;

    if (typeof BroadcastChannel !== "undefined") {
      this.channel = new BroadcastChannel(this.channelName);
      this.channel.onmessage = (evt: MessageEvent) => {
        if (evt.data && evt.data.type === "tokens_updated") {
          this.notify(evt.data.tokens as KlavoTokenSet | null);
        }
      };
    }
  }

  onAuthStateChange(listener: (tokens: KlavoTokenSet | null) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notify(tokens: KlavoTokenSet | null): void {
    for (const listener of this.listeners) {
      listener(tokens);
    }
  }

  getCachedTokens(): KlavoTokenSet | null {
    if (!this.storage) return null;
    try {
      const raw = this.storage.getItem(this.tokenKey);
      if (!raw) return null;
      return JSON.parse(raw) as KlavoTokenSet;
    } catch {
      return null;
    }
  }

  private saveTokens(tokens: KlavoTokenSet | null): void {
    if (this.storage) {
      if (tokens) {
        this.storage.setItem(this.tokenKey, JSON.stringify(tokens));
      } else {
        this.storage.removeItem(this.tokenKey);
      }
    }
    this.channel?.postMessage({ type: "tokens_updated", tokens });
    this.notify(tokens);
  }

  private isFresh(tokens: KlavoTokenSet | null): tokens is KlavoTokenSet {
    return Boolean(tokens && tokens.accessToken && tokens.expiresAt - REFRESH_BUFFER_MS > Date.now());
  }

  async buildAuthorizeUrl(options?: {
    prompt?: "login" | "create" | "none";
    organization?: string;
    connection?: string;
    loginHint?: string;
    state?: string;
    nonce?: string;
    attribution?: KlavoAttributionParams;
  }): Promise<string> {
    const { verifier, challenge } = await generatePkcePair();
    const state = options?.state ?? randomToken(16);
    const nonce = options?.nonce ?? randomToken(16);
    if (this.storage) {
      this.storage.setItem(this.pkceKey, JSON.stringify({ verifier, state, nonce }));
    }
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
      for (const key of ATTRIBUTION_PARAM_KEYS) {
        const val = options.attribution[key]?.trim();
        if (val && val.length <= 128) url.searchParams.set(key, val);
      }
    }
    return url.toString();
  }

  async signInRedirect(options?: {
    organization?: string;
    connection?: string;
    loginHint?: string;
    attribution?: KlavoAttributionParams;
  }): Promise<void> {
    const url = await this.buildAuthorizeUrl({
      organization: options?.organization,
      connection: options?.connection,
      loginHint: options?.loginHint,
      attribution: options?.attribution,
    });
    window.location.assign(url);
  }

  async signUpRedirect(options?: { organization?: string; attribution?: KlavoAttributionParams }): Promise<void> {
    const url = await this.buildAuthorizeUrl({
      prompt: "create",
      organization: options?.organization,
      attribution: options?.attribution,
    });
    window.location.assign(url);
  }

  async handleRedirectCallback(callbackUrl?: string): Promise<KlavoTokenSet> {
    const url = new URL(callbackUrl ?? window.location.href);
    const error = url.searchParams.get("error");
    if (error) {
      throw new Error(url.searchParams.get("error_description") ?? error);
    }
    const iss = url.searchParams.get("iss");
    if (iss !== null && iss.replace(/\/+$/, "") !== this.issuer) {
      throw new Error("RFC 9207 issuer mismatch in callback URL.");
    }
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code) throw new Error("Missing authorization code in callback URL.");

    const storedRaw = this.storage?.getItem(this.pkceKey);
    const stored = storedRaw
      ? (JSON.parse(storedRaw) as { verifier: string; state: string; nonce?: string })
      : null;
    if (!stored || !state || !constantTimeEqual(stored.state, state)) {
      throw new Error("Invalid OAuth state parameter.");
    }
    this.storage?.removeItem(this.pkceKey);

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri,
      client_id: this.clientId,
      code_verifier: stored.verifier,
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
    if (stored.nonce && effectiveScopes.includes("openid")) {
      if (typeof data.id_token !== "string" || !data.id_token) {
        throw new Error("Missing id_token in authorization_code response (required for OIDC nonce verification).");
      }
      const idClaims = decodeJwtPayloadUnsafe(data.id_token);
      if (typeof idClaims.nonce !== "string" || !constantTimeEqual(idClaims.nonce, stored.nonce)) {
        throw new Error("OIDC id_token nonce mismatch.");
      }
    } else if (stored.nonce && typeof data.id_token === "string") {
      const idClaims = decodeJwtPayloadUnsafe(data.id_token);
      if (typeof idClaims.nonce !== "string" || !constantTimeEqual(idClaims.nonce, stored.nonce)) {
        throw new Error("OIDC id_token nonce mismatch.");
      }
    }
    const tokenSet = this.toTokenSet(data);
    this.saveTokens(tokenSet);
    return tokenSet;
  }

  private toTokenSet(data: Record<string, unknown>, prevRefresh?: string): KlavoTokenSet {
    const accessToken = String(data.access_token ?? "");
    const idToken = typeof data.id_token === "string" ? data.id_token : undefined;
    const expiresIn = Number(data.expires_in ?? 3600);
    const accessClaims = decodeJwtPayloadUnsafe(accessToken);
    const idClaims = idToken ? decodeJwtPayloadUnsafe(idToken) : {};
    return {
      accessToken,
      refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : prevRefresh,
      expiresAt: Date.now() + expiresIn * 1000,
      scope: typeof data.scope === "string" ? data.scope : this.scope,
      tokenType: String(data.token_type ?? "Bearer"),
      claims: { ...idClaims, ...accessClaims },
    };
  }

  private async acquireLocalStorageLock(ownerNonce: string): Promise<boolean> {
    if (!this.storage) return true;
    const now = Date.now();
    const raw = this.storage.getItem(this.lockKey);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as RefreshLockRecord;
        if (parsed.expiresAt > now) {
          return false;
        }
      } catch {
        // Corrupt lock record — reclaim immediately
      }
    }
    const record: RefreshLockRecord = {
      ownerNonce,
      expiresAt: now + this.lockTtlMs,
    };
    this.storage.setItem(this.lockKey, JSON.stringify(record));
    // Re-read CAS check to detect racing tab overwrite
    const confirmRaw = this.storage.getItem(this.lockKey);
    if (!confirmRaw) return false;
    try {
      const confirmed = JSON.parse(confirmRaw) as RefreshLockRecord;
      return confirmed.ownerNonce === ownerNonce;
    } catch {
      return false;
    }
  }

  private releaseLocalStorageLock(ownerNonce: string): void {
    if (!this.storage) return;
    const raw = this.storage.getItem(this.lockKey);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw) as RefreshLockRecord;
      if (parsed.ownerNonce === ownerNonce) {
        this.storage.removeItem(this.lockKey);
      }
    } catch {
      this.storage.removeItem(this.lockKey);
    }
  }

  private async withRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
    const nav = typeof navigator !== "undefined" ? (navigator as Navigator & { locks?: LockManager }) : undefined;
    if (nav?.locks?.request) {
      return nav.locks.request(`klavo_refresh_${this.clientId}`, async () => fn());
    }

    const ownerNonce = randomToken(16);
    const deadline = Date.now() + this.lockTtlMs + 2000;
    while (Date.now() < deadline) {
      if (await this.acquireLocalStorageLock(ownerNonce)) {
        try {
          return await fn();
        } finally {
          this.releaseLocalStorageLock(ownerNonce);
        }
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error("Timed out waiting for cross-tab Klavo token refresh lock.");
  }

  /**
   * Obtain a fresh access token, deduplicating concurrent refreshes across tabs.
   * Always re-checks the persisted token cache inside the lock before POSTing /oidc/token.
   */
  async getAccessToken(options?: { forceRefresh?: boolean; organization?: string }): Promise<string> {
    const cached = this.getCachedTokens();
    if (!options?.forceRefresh && !options?.organization && this.isFresh(cached)) {
      return cached.accessToken;
    }

    return this.withRefreshLock(async () => {
      // Mandatory post-lock cache re-check (unless explicit org switch override)
      const latest = this.getCachedTokens();
      if (!options?.organization && !options?.forceRefresh && this.isFresh(latest)) {
        return latest.accessToken;
      }
      if (!latest?.refreshToken) {
        throw new Error("No refresh token available. User must sign in again.");
      }

      const body = new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: latest.refreshToken,
        client_id: this.clientId,
      });
      if (this.resource) body.set("resource", this.resource);
      if (options?.organization) body.set("organization", assertValidOrgSlug(options.organization));

      const resp = await this.fetchFn(`${this.issuer}/oidc/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      const data = (await resp.json()) as Record<string, unknown>;
      if (!resp.ok) {
        // Keep existing session on failed org switch (server preserves old refresh_token too!)
        if (options?.organization) {
          const err = new Error(String(data.error_description ?? data.error ?? `HTTP ${resp.status}`)) as Error & {
            mfaRequired?: boolean;
          };
          if (data.mfa_required) err.mfaRequired = true;
          throw err;
        }
        const oauthError = String(data.error ?? "");
        if (
          oauthError === "invalid_grant" ||
          oauthError === "invalid_client" ||
          oauthError === "unauthorized_client"
        ) {
          this.saveTokens(null);
        }
        throw new Error(String(data.error_description ?? data.error ?? `HTTP ${resp.status}`));
      }

      const nextTokens = this.toTokenSet(data, latest.refreshToken);
      this.saveTokens(nextTokens);
      return nextTokens.accessToken;
    });
  }

  /** Zero-redirect workspace switch exchanging the current refresh token for target org claims. */
  async switchOrganization(organization: string): Promise<KlavoTokenSet> {
    assertValidOrgSlug(organization);
    await this.getAccessToken({ organization });
    const updated = this.getCachedTokens();
    if (!updated) throw new Error("Organization switch did not return tokens.");
    return updated;
  }

  signOutRedirect(): void {
    this.saveTokens(null);
    const url = new URL(`${this.issuer}/oidc/logout`);
    url.searchParams.set("client_id", this.clientId);
    if (this.postLogoutRedirectUri) {
      url.searchParams.set("post_logout_redirect_uri", this.postLogoutRedirectUri);
    }
    window.location.assign(url.toString());
  }

  getAccountPortalUrl(options?: { returnTo?: string; includeClientId?: boolean }): string {
    const url = new URL(`${this.issuer}/flows/account/`);
    if (options?.includeClientId !== false && this.clientId) {
      url.searchParams.set("client_id", this.clientId);
    }
    if (options?.returnTo) {
      url.searchParams.set("return_to", options.returnTo);
    }
    return url.toString();
  }

  getOrgPortalUrl(
    orgSlugOrOptions?: string | { orgSlug?: string; returnTo?: string; includeClientId?: boolean }
  ): string {
    const opts = typeof orgSlugOrOptions === "string" ? { orgSlug: orgSlugOrOptions } : (orgSlugOrOptions ?? {});
    const safeSlug = opts.orgSlug !== undefined ? assertValidOrgSlug(opts.orgSlug) : undefined;
    const base = safeSlug
      ? `${this.issuer}/flows/org/${encodeURIComponent(safeSlug)}/`
      : `${this.issuer}/flows/org/`;
    const url = new URL(base);
    if (opts.includeClientId !== false && this.clientId) {
      url.searchParams.set("client_id", this.clientId);
    }
    if (opts.returnTo) {
      url.searchParams.set("return_to", opts.returnTo);
    }
    return url.toString();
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
    if (resp.status === 204) {
      return {} as T;
    }
    const rawText = await resp.text();
    let parsed: Record<string, unknown> = {};
    if (rawText) {
      try {
        parsed = JSON.parse(rawText) as Record<string, unknown>;
      } catch {
        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status}: ${rawText.slice(0, 200)}`);
        }
        throw new Error("Invalid JSON response from server.");
      }
    }
    if (!resp.ok) {
      throw new Error(String(parsed.error_description ?? parsed.error ?? `HTTP ${resp.status}`));
    }
    return parsed as T;
  }

  listMemberships(): Promise<{ memberships: KlavoMembership[] }> {
    return this.orgRequest("GET", "/oidc/org/memberships");
  }

  getCurrentOrg(): Promise<{
    organization: KlavoOrgSummary;
    membership: { id: string; role: string; roles: string[]; max_rank: number; permissions: string[]; permissions_truncated: boolean };
    defined_permissions: Array<{ key: string; label: string; description: string }>;
  }> {
    return this.orgRequest("GET", "/oidc/org/current");
  }

  listMembers(): Promise<{ members: KlavoOrgMember[] }> {
    return this.orgRequest("GET", "/oidc/org/members");
  }

  inviteMember(payload: { email: string; role_id?: string; role_key?: string; expires_days?: number }): Promise<{
    invitation: KlavoOrgInvitation;
    invite_url: string;
    email_sent: boolean;
  }> {
    return this.orgRequest("POST", "/oidc/org/members", payload);
  }

  updateMemberRoles(
    membershipId: string,
    payload: { role_id?: string; additional_role_ids?: string[]; status?: "active" | "suspended" }
  ): Promise<{ member: KlavoOrgMember }> {
    return this.orgRequest("PATCH", `/oidc/org/members/${encodeURIComponent(membershipId)}`, payload);
  }

  removeMember(membershipId: string): Promise<{ deleted: boolean }> {
    return this.orgRequest("DELETE", `/oidc/org/members/${encodeURIComponent(membershipId)}`);
  }

  listInvitations(): Promise<{ invitations: KlavoOrgInvitation[] }> {
    return this.orgRequest("GET", "/oidc/org/invitations");
  }

  revokeInvitation(inviteId: string): Promise<{ revoked: boolean }> {
    return this.orgRequest("DELETE", `/oidc/org/invitations/${encodeURIComponent(inviteId)}`);
  }

  listRoles(): Promise<{ roles: KlavoOrgRole[] }> {
    return this.orgRequest("GET", "/oidc/org/roles");
  }

  createRole(payload: { key: string; name: string; description?: string; permissions: string[] }): Promise<{ role: KlavoOrgRole }> {
    return this.orgRequest("POST", "/oidc/org/roles", payload);
  }

  updateRole(roleId: string, payload: { name?: string; description?: string; permissions?: string[] }): Promise<{ role: KlavoOrgRole }> {
    return this.orgRequest("PATCH", `/oidc/org/roles/${encodeURIComponent(roleId)}`, payload);
  }

  deleteRole(roleId: string): Promise<{ deleted: boolean }> {
    return this.orgRequest("DELETE", `/oidc/org/roles/${encodeURIComponent(roleId)}`);
  }

  close(): void {
    this.channel?.close();
  }
}

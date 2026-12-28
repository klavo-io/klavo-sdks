/**
 * @klavo-io/nextjs — Next.js App Router BFF helper for Klavo.
 *
 * Security invariants:
 * - Seals sessions and PKCE transaction cookies using Web Crypto AES-256-GCM in HttpOnly cookies
 *   (SameSite=Lax, Path=/, Secure on HTTPS) with >= 32-char KLAVO_SESSION_SECRET.
 * - Omits raw RS256 id_token JWT from cookies; stores compact user claims (sub, email, email_verified, name, picture).
 * - Automatically splits base64url ciphertext into cookies `klavo_session.0`, `klavo_session.1`, ...
 *   strictly <= 3800 bytes per Set-Cookie header so RFC 6265 4096-byte browser limits are never breached.
 * - Rejects missing/tampered/reordered chunks via AES-256-GCM authentication tag failure.
 * - Deterministically expires any stale higher-numbered trailing chunks on rotation or logout.
 * - Validates RFC 9207 `iss`, OIDC `nonce`, `returnTo` open-redirect safety, and same-origin POST CSRF.
 */

export const SESSION_COOKIE_BASE = "klavo_session";
export const MAX_COOKIE_HEADER_BYTES = 3800;

const ORG_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export interface KlavoCompactUser {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
}

export interface KlavoSessionPayload {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number; // epoch ms
  user: KlavoCompactUser;
  orgId?: string;
  orgSlug?: string;
  orgRole?: string;
  orgRoles?: string[];
  orgPermissions?: string[];
  scopes?: string[];
}

export interface SerializedCookie {
  name: string;
  value: string;
  options: {
    httpOnly: true;
    sameSite: "lax";
    path: "/";
    secure: boolean;
    maxAge: number;
  };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function assertValidOrgSlug(orgSlug: string): string {
  if (!ORG_SLUG_RE.test(orgSlug)) {
    throw new Error(`Invalid organization identifier '${orgSlug}'.`);
  }
  return orgSlug;
}

async function deriveAesKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 32) {
    throw new Error("KLAVO_SESSION_SECRET must be at least 32 characters.");
  }
  const raw = new TextEncoder().encode(secret);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", raw);
  return globalThis.crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function sealJsonValue(value: unknown, secret: string): Promise<string> {
  const key = await deriveAesKey(secret);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ciphertext = new Uint8Array(
    await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
  );
  return `${bytesToBase64Url(iv)}.${bytesToBase64Url(ciphertext)}`;
}

async function unsealJsonValue<T>(sealed: string, secret: string): Promise<T | null> {
  const dot = sealed.indexOf(".");
  if (dot <= 0) return null;
  try {
    const iv = base64UrlToBytes(sealed.slice(0, dot));
    const ct = base64UrlToBytes(sealed.slice(dot + 1));
    const key = await deriveAesKey(secret);
    const plaintext = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as BufferSource },
      key,
      ct as BufferSource
    );
    return JSON.parse(new TextDecoder().decode(plaintext)) as T;
  } catch {
    return null;
  }
}

function decodeJwtClaimsUnsafe(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3) return {};
  try {
    return JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[1]))) as Record<string, unknown>;
  } catch {
    return {};
  }
}

/** Extract compact session payload omitting raw RS256 id_token, preserving prior user/refresh fields when omitted on refresh. */
export function buildCompactSessionFromTokens(
  tokens: {
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
    id_token?: string;
    scope?: string;
  },
  existingSession?: KlavoSessionPayload
): KlavoSessionPayload {
  const atClaims = decodeJwtClaimsUnsafe(tokens.access_token);
  const idClaims = tokens.id_token ? decodeJwtClaimsUnsafe(tokens.id_token) : {};
  const rawScope = typeof tokens.scope === "string" ? tokens.scope : String(atClaims.scope ?? "");
  const resolvedSub = String(idClaims.sub ?? atClaims.sub ?? existingSession?.user.sub ?? "");
  const canKeepExistingUser =
    !tokens.id_token &&
    existingSession !== undefined &&
    (!atClaims.sub || String(atClaims.sub) === existingSession.user.sub);
  const user: KlavoCompactUser = canKeepExistingUser
    ? { ...existingSession.user, sub: resolvedSub }
    : {
        sub: resolvedSub,
        email: typeof idClaims.email === "string" ? idClaims.email : undefined,
        email_verified: typeof idClaims.email_verified === "boolean" ? idClaims.email_verified : undefined,
        name: typeof idClaims.name === "string" ? idClaims.name : undefined,
        picture: typeof idClaims.picture === "string" ? idClaims.picture : undefined,
      };
  return {
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token ?? existingSession?.refreshToken,
    expiresAt: Date.now() + Number(tokens.expires_in ?? 3600) * 1000,
    user,
    orgId: typeof atClaims.org_id === "string" ? atClaims.org_id : undefined,
    orgSlug: typeof atClaims.org_slug === "string" ? atClaims.org_slug : undefined,
    orgRole: typeof atClaims.org_role === "string" ? atClaims.org_role : undefined,
    orgRoles: Array.isArray(atClaims.org_roles)
      ? atClaims.org_roles.filter((x): x is string => typeof x === "string")
      : undefined,
    orgPermissions: Array.isArray(atClaims.org_permissions)
      ? atClaims.org_permissions.filter((x): x is string => typeof x === "string")
      : undefined,
    scopes: rawScope ? rawScope.split(/\s+/).filter(Boolean) : [],
  };
}

function estimateAttrOverhead(name: string, secure: boolean, maxAge: number): number {
  const sample = `${name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
  return new TextEncoder().encode(sample).length;
}

/** Encrypt a session payload into AES-256-GCM chunks each strictly <= 3800 bytes. */
export async function sealSessionCookies(
  payload: KlavoSessionPayload,
  secret: string,
  options?: {
    cookieBase?: string;
    secure?: boolean;
    maxAgeSeconds?: number;
    existingCookieNames?: string[];
  }
): Promise<SerializedCookie[]> {
  const base = options?.cookieBase ?? SESSION_COOKIE_BASE;
  const secure = options?.secure ?? true;
  const maxAge = options?.maxAgeSeconds ?? 60 * 60 * 24 * 7;
  const sealed = await sealJsonValue(payload, secret);

  const prefix = `${base}.`;
  // Reserve conservative margin for index suffix + cookie attributes so every cookie header stays <= 3800 bytes
  const maxChunkLen = MAX_COOKIE_HEADER_BYTES - estimateAttrOverhead(`${prefix}99`, secure, maxAge) - 16;
  const chunks: string[] = [];
  for (let i = 0; i < sealed.length; i += maxChunkLen) {
    chunks.push(sealed.slice(i, i + maxChunkLen));
  }

  const out: SerializedCookie[] = chunks.map((value, idx) => ({
    name: `${prefix}${idx}`,
    value,
    options: { httpOnly: true, sameSite: "lax", path: "/", secure, maxAge },
  }));

  // Expire any stale higher-numbered trailing chunks present on incoming request
  const existing = options?.existingCookieNames ?? [];
  for (const name of existing) {
    if (!name.startsWith(prefix)) continue;
    const suffix = name.slice(prefix.length);
    if (!/^\d+$/.test(suffix)) continue;
    const idx = Number(suffix);
    if (idx >= chunks.length) {
      out.push({
        name,
        value: "",
        options: { httpOnly: true, sameSite: "lax", path: "/", secure, maxAge: 0 },
      });
    }
  }
  return out;
}

/** Generate deletion cookies for all session chunks on logout. */
export function clearSessionCookies(
  existingCookieNames: string[],
  options?: { cookieBase?: string; secure?: boolean }
): SerializedCookie[] {
  const base = options?.cookieBase ?? SESSION_COOKIE_BASE;
  const secure = options?.secure ?? true;
  const prefix = `${base}.`;
  const names = new Set<string>([`${prefix}0`]);
  for (const name of existingCookieNames) {
    if (name.startsWith(prefix) && /^\d+$/.test(name.slice(prefix.length))) {
      names.add(name);
    }
  }
  return Array.from(names)
    .sort()
    .map((name) => ({
      name,
      value: "",
      options: { httpOnly: true, sameSite: "lax" as const, path: "/" as const, secure, maxAge: 0 },
    }));
}

/** Reassemble contiguous chunks `.0..N` and AES-256-GCM decrypt (returns null on tampering/truncation). */
export async function unsealSessionCookies(
  cookies: Record<string, string | undefined>,
  secret: string,
  options?: { cookieBase?: string }
): Promise<KlavoSessionPayload | null> {
  const base = options?.cookieBase ?? SESSION_COOKIE_BASE;
  const prefix = `${base}.`;

  const indices: number[] = [];
  for (const [name, value] of Object.entries(cookies)) {
    if (!name.startsWith(prefix) || typeof value !== "string" || value.length === 0) continue;
    const suffix = name.slice(prefix.length);
    if (/^\d+$/.test(suffix)) {
      indices.push(Number(suffix));
    }
  }
  if (indices.length === 0) return null;
  indices.sort((a, b) => a - b);
  // Require strict contiguous 0..N-1 sequence (reject missing middle/leading chunks)
  for (let i = 0; i < indices.length; i++) {
    if (indices[i] !== i) return null;
  }

  const combined = indices.map((i) => cookies[`${prefix}${i}`] ?? "").join("");
  const parsed = await unsealJsonValue<KlavoSessionPayload>(combined, secret);
  if (!parsed || typeof parsed.accessToken !== "string" || !parsed.user?.sub) {
    return null;
  }
  return parsed;
}

export function formatSetCookie(cookie: SerializedCookie): string {
  const parts = [
    `${cookie.name}=${cookie.value}`,
    `Path=${cookie.options.path}`,
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${cookie.options.maxAge}`,
  ];
  if (cookie.options.secure) parts.push("Secure");
  return parts.join("; ");
}

export function parseCookieHeader(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key) out[key] = value;
  }
  return out;
}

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

/** Extract sanitized first-touch attribution params from a request/page URL. */
export function captureAttributionFromUrl(rawUrl: string): KlavoAttributionParams {
  const out: KlavoAttributionParams = {};
  try {
    const parsed = new URL(rawUrl);
    for (const key of ATTRIBUTION_PARAM_KEYS) {
      const val = parsed.searchParams.get(key)?.trim();
      if (!val || val.length > 128 || /[\x00-\x1f\x7f]/.test(val)) continue;
      if (key === "ph_distinct_id" && ["anonymous", "guest", "null", "undefined", "none", "true", "false", "0"].includes(val.toLowerCase())) continue;
      out[key] = val;
    }
  } catch {
    // Ignore malformed URLs
  }
  return out;
}

export interface KlavoNextConfig {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  appUrl?: string;
  redirectUri?: string;
  postLogoutRedirectUri?: string;
  sessionSecret: string;
  scopes?: string;
  scope?: string;
  resource?: string;
  cookieBase?: string;
}

function isValidRelativeReturnTo(raw: string | null | undefined): raw is string {
  return Boolean(
    raw &&
      raw.startsWith("/") &&
      !raw.startsWith("//") &&
      !raw.includes("\\") &&
      !/[\x00-\x1f\x7f]/.test(raw)
  );
}

function sanitizeReturnTo(raw: string | null | undefined): string {
  return isValidRelativeReturnTo(raw) ? raw : "/";
}

function isSameOriginPost(request: Request, appOrigin?: string): boolean {
  const allowedOrigins = new Set<string>([new URL(request.url).origin]);
  if (appOrigin) allowedOrigins.add(appOrigin);
  const secFetchSite = request.headers.get("sec-fetch-site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  const origin = request.headers.get("origin");
  if (origin !== null) {
    return allowedOrigins.has(origin);
  }
  return secFetchSite === "same-origin";
}

function matchesPathSegmentPrefix(pathname: string, prefix: string): boolean {
  const norm = prefix.replace(/\/+$/, "") || "/";
  if (norm === "/") return pathname.startsWith("/");
  return pathname === norm || pathname.startsWith(`${norm}/`);
}

async function readNextCookies(): Promise<Record<string, string>> {
  // Non-literal dynamic import avoids adding `next` to @klavo-io/sdk-workspace devDependencies.
  const modName = "next/headers";
  const mod = (await import(modName)) as {
    cookies: () => Promise<{ getAll: () => Array<{ name: string; value: string }> }>;
  };
  const store = await mod.cookies();
  const out: Record<string, string> = {};
  for (const entry of store.getAll()) {
    out[entry.name] = entry.value;
  }
  return out;
}

export async function getKlavoPrincipal(
  request?: Request,
  config?: Pick<KlavoNextConfig, "sessionSecret" | "cookieBase">
): Promise<KlavoSessionPayload | null> {
  const secret = config?.sessionSecret ?? process.env.KLAVO_SESSION_SECRET ?? "";
  const cookies = request
    ? parseCookieHeader(request.headers.get("cookie"))
    : await readNextCookies();
  return unsealSessionCookies(cookies, secret, { cookieBase: config?.cookieBase });
}

export async function requireKlavoPermission(
  permission: string,
  config?: Pick<KlavoNextConfig, "sessionSecret" | "cookieBase">
): Promise<KlavoSessionPayload>;
export async function requireKlavoPermission(
  request: Request,
  permission: string,
  config?: Pick<KlavoNextConfig, "sessionSecret" | "cookieBase">
): Promise<KlavoSessionPayload>;
export async function requireKlavoPermission(
  permissionOrRequest: string | Request,
  permissionOrConfig?: string | Pick<KlavoNextConfig, "sessionSecret" | "cookieBase">,
  maybeConfig?: Pick<KlavoNextConfig, "sessionSecret" | "cookieBase">
): Promise<KlavoSessionPayload> {
  const isRequestMode = typeof permissionOrRequest !== "string";
  const request = isRequestMode ? permissionOrRequest : undefined;
  const permission = isRequestMode ? String(permissionOrConfig ?? "") : permissionOrRequest;
  const cfg = isRequestMode
    ? maybeConfig
    : (permissionOrConfig as Pick<KlavoNextConfig, "sessionSecret" | "cookieBase"> | undefined);
  const session = await getKlavoPrincipal(request, cfg);
  if (!session) throw new Error("UNAUTHENTICATED");
  if (!session.orgPermissions?.includes(permission)) throw new Error("FORBIDDEN");
  return session;
}

export function klavoMiddleware(config: Pick<KlavoNextConfig, "sessionSecret" | "cookieBase">) {
  return async (request: Request, protectedPrefixes: string[] = ["/dashboard"]): Promise<Response | null> => {
    const url = new URL(request.url);
    const isProtected = protectedPrefixes.some((p) => matchesPathSegmentPrefix(url.pathname, p));
    if (!isProtected) return null;
    const session = await getKlavoPrincipal(request, config);
    if (!session || session.expiresAt <= Date.now()) {
      const loginUrl = new URL("/api/auth/login", url.origin);
      loginUrl.searchParams.set("returnTo", url.pathname + url.search);
      return Response.redirect(loginUrl.toString(), 302);
    }
    return null;
  };
}

export function buildKlavoAccountPortalUrl(
  config: Pick<KlavoNextConfig, "issuer" | "clientId">,
  options?: { returnTo?: string }
): string {
  const issuer = config.issuer.replace(/\/+$/, "");
  const url = new URL(`${issuer}/flows/account/`);
  if (config.clientId) url.searchParams.set("client_id", config.clientId);
  if (options?.returnTo) url.searchParams.set("return_to", options.returnTo);
  return url.toString();
}

export function buildKlavoOrgPortalUrl(
  config: Pick<KlavoNextConfig, "issuer" | "clientId">,
  options?: { orgSlug?: string; returnTo?: string }
): string {
  const issuer = config.issuer.replace(/\/+$/, "");
  const safeSlug = options?.orgSlug !== undefined ? assertValidOrgSlug(options.orgSlug) : undefined;
  const base = safeSlug
    ? `${issuer}/flows/org/${encodeURIComponent(safeSlug)}/`
    : `${issuer}/flows/org/`;
  const url = new URL(base);
  if (config.clientId) url.searchParams.set("client_id", config.clientId);
  if (options?.returnTo) url.searchParams.set("return_to", options.returnTo);
  return url.toString();
}

export function createKlavoRouteHandlers(config: KlavoNextConfig) {
  if (!config.sessionSecret || config.sessionSecret.length < 32) {
    throw new Error("KLAVO_SESSION_SECRET must be at least 32 characters.");
  }
  const issuer = config.issuer.replace(/\/+$/, "");
  const normalizedAppUrl = config.appUrl?.replace(/\/+$/, "");
  const redirectUri = config.redirectUri ?? (normalizedAppUrl ? `${normalizedAppUrl}/api/auth/callback` : "");
  if (!redirectUri) {
    throw new Error("KlavoNextConfig requires either 'appUrl' or 'redirectUri'.");
  }
  const postLogoutRedirectUri = config.postLogoutRedirectUri ?? normalizedAppUrl;
  const appOrigin = normalizedAppUrl ? new URL(normalizedAppUrl).origin : undefined;
  const scope = config.scopes ?? config.scope ?? "openid profile email organizations offline_access";
  const secure = redirectUri.startsWith("https://");

  const pkceCookieName = `${config.cookieBase ?? SESSION_COOKIE_BASE}_pkce`;

  async function buildLoginRedirect(request: Request, prompt?: "create"): Promise<Response> {
    const verifierBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const verifier = bytesToBase64Url(verifierBytes);
    const challenge = bytesToBase64Url(
      new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))
    );
    const state = bytesToBase64Url(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    const nonce = bytesToBase64Url(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    const authUrl = new URL(`${issuer}/oidc/authorize`);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", config.clientId);
    authUrl.searchParams.set("redirect_uri", redirectUri);
    authUrl.searchParams.set("scope", scope);
    authUrl.searchParams.set("state", state);
    authUrl.searchParams.set("nonce", nonce);
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    if (config.resource) authUrl.searchParams.set("resource", config.resource);
    if (prompt) authUrl.searchParams.set("prompt", prompt);

    const reqUrl = new URL(request.url);
    const returnTo = sanitizeReturnTo(reqUrl.searchParams.get("returnTo"));
    const reqOrg = reqUrl.searchParams.get("organization");
    if (reqOrg && ORG_SLUG_RE.test(reqOrg)) authUrl.searchParams.set("organization", reqOrg);
    const reqConnection = reqUrl.searchParams.get("connection");
    if (reqConnection) authUrl.searchParams.set("connection", reqConnection);
    const reqLoginHint = reqUrl.searchParams.get("login_hint");
    if (reqLoginHint) authUrl.searchParams.set("login_hint", reqLoginHint);
    const attribution = captureAttributionFromUrl(request.url);
    for (const [k, v] of Object.entries(attribution)) {
      if (v) authUrl.searchParams.set(k, v);
    }
    const sealedPkce = await sealJsonValue({ verifier, state, nonce, returnTo }, config.sessionSecret);
    const headers = new Headers({ Location: authUrl.toString() });
    headers.append(
      "Set-Cookie",
      `${pkceCookieName}=${sealedPkce}; Path=/; HttpOnly; SameSite=Lax; Max-Age=600${secure ? "; Secure" : ""}`
    );
    return new Response(null, { status: 302, headers });
  }

  const handlers = {
    login: (request: Request) => buildLoginRedirect(request),
    signup: (request: Request) => buildLoginRedirect(request, "create"),

    callback: async (request: Request): Promise<Response> => {
      const url = new URL(request.url);
      if (url.searchParams.get("error")) {
        return new Response(url.searchParams.get("error_description") ?? "OAuth authorization failed", { status: 400 });
      }
      const cbIss = url.searchParams.get("iss");
      if (cbIss !== null && cbIss.replace(/\/+$/, "") !== issuer) {
        return new Response("Invalid issuer", { status: 400 });
      }
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const cookies = parseCookieHeader(request.headers.get("cookie"));
      const rawPkce = cookies[pkceCookieName];
      if (!code || !rawPkce) return new Response("Invalid OAuth callback", { status: 400 });
      const pkce = await unsealJsonValue<{
        verifier: string;
        state: string;
        nonce?: string;
        returnTo?: string;
      }>(rawPkce, config.sessionSecret);
      if (!pkce || !pkce.verifier || !pkce.state || !state || !constantTimeEqual(pkce.state, state)) {
        return new Response("Invalid state", { status: 400 });
      }

      const body = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        client_id: config.clientId,
        code_verifier: pkce.verifier,
      });
      if (config.clientSecret) body.set("client_secret", config.clientSecret);
      if (config.resource) body.set("resource", config.resource);

      const resp = await fetch(`${issuer}/oidc/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      if (!resp.ok) return new Response(await resp.text(), { status: 401 });
      const tokenPayload = (await resp.json()) as {
        access_token: string;
        refresh_token?: string;
        expires_in?: number;
        id_token?: string;
        scope?: string;
      };
      const effectiveScopes = scope.split(/\s+/).filter(Boolean);
      if (pkce.nonce && effectiveScopes.includes("openid")) {
        if (typeof tokenPayload.id_token !== "string" || !tokenPayload.id_token) {
          return new Response("Missing id_token in OIDC callback response", { status: 400 });
        }
        const idClaims = decodeJwtClaimsUnsafe(tokenPayload.id_token);
        if (typeof idClaims.nonce !== "string" || !constantTimeEqual(idClaims.nonce, pkce.nonce)) {
          return new Response("Invalid id_token nonce", { status: 400 });
        }
      } else if (pkce.nonce && tokenPayload.id_token) {
        const idClaims = decodeJwtClaimsUnsafe(tokenPayload.id_token);
        if (typeof idClaims.nonce !== "string" || !constantTimeEqual(idClaims.nonce, pkce.nonce)) {
          return new Response("Invalid id_token nonce", { status: 400 });
        }
      }
      const session = buildCompactSessionFromTokens(tokenPayload);
      const sealed = await sealSessionCookies(session, config.sessionSecret, {
        cookieBase: config.cookieBase,
        secure,
        existingCookieNames: Object.keys(cookies),
      });
      const headers = new Headers({ Location: sanitizeReturnTo(pkce.returnTo) });
      for (const c of sealed) headers.append("Set-Cookie", formatSetCookie(c));
      headers.append("Set-Cookie", `${pkceCookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? "; Secure" : ""}`);
      return new Response(null, { status: 302, headers });
    },

    refresh: async (request: Request, organization?: string): Promise<Response> => {
      if (!isSameOriginPost(request, appOrigin)) {
        return Response.json({ error: "csrf_rejected" }, { status: 403 });
      }
      const cookies = parseCookieHeader(request.headers.get("cookie"));
      const existing = await unsealSessionCookies(cookies, config.sessionSecret, {
        cookieBase: config.cookieBase,
      });
      if (!existing?.refreshToken) return Response.json({ error: "unauthorized" }, { status: 401 });

      const body = new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: existing.refreshToken,
        client_id: config.clientId,
      });
      if (config.clientSecret) body.set("client_secret", config.clientSecret);
      if (config.resource) body.set("resource", config.resource);
      if (organization) {
        if (!ORG_SLUG_RE.test(organization)) {
          return Response.json({ error: "invalid_organization" }, { status: 400 });
        }
        body.set("organization", organization);
      }

      const resp = await fetch(`${issuer}/oidc/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      if (!resp.ok) return new Response(await resp.text(), { status: resp.status });
      const data = (await resp.json()) as {
        access_token: string;
        refresh_token?: string;
        expires_in?: number;
        id_token?: string;
        scope?: string;
      };
      const nextSession = buildCompactSessionFromTokens(data, existing);
      const sealed = await sealSessionCookies(nextSession, config.sessionSecret, {
        cookieBase: config.cookieBase,
        secure,
        existingCookieNames: Object.keys(cookies),
      });
      const headers = new Headers({ "Content-Type": "application/json" });
      for (const c of sealed) headers.append("Set-Cookie", formatSetCookie(c));
      return new Response(JSON.stringify({ ok: true, org_slug: nextSession.orgSlug }), { status: 200, headers });
    },

    switchOrg: async (request: Request): Promise<Response> => {
      if (!isSameOriginPost(request, appOrigin)) {
        return Response.json({ error: "csrf_rejected" }, { status: 403 });
      }
      const body = (await request.json()) as { organization?: string };
      if (!body.organization) return Response.json({ error: "organization is required" }, { status: 400 });
      if (!ORG_SLUG_RE.test(body.organization)) {
        return Response.json({ error: "invalid_organization" }, { status: 400 });
      }
      const cookies = parseCookieHeader(request.headers.get("cookie"));
      const existing = await unsealSessionCookies(cookies, config.sessionSecret, {
        cookieBase: config.cookieBase,
      });
      if (!existing?.refreshToken) return Response.json({ error: "unauthorized" }, { status: 401 });
      const form = new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: existing.refreshToken,
        client_id: config.clientId,
        organization: body.organization,
      });
      if (config.clientSecret) form.set("client_secret", config.clientSecret);
      if (config.resource) form.set("resource", config.resource);
      const resp = await fetch(`${issuer}/oidc/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form,
      });
      const data = await resp.json();
      if (!resp.ok) return Response.json(data, { status: resp.status });
      const nextSession = buildCompactSessionFromTokens(
        data as { access_token: string; refresh_token?: string; expires_in?: number; id_token?: string; scope?: string },
        existing
      );
      const sealed = await sealSessionCookies(nextSession, config.sessionSecret, {
        cookieBase: config.cookieBase,
        secure,
        existingCookieNames: Object.keys(cookies),
      });
      const headers = new Headers({ "Content-Type": "application/json" });
      for (const c of sealed) headers.append("Set-Cookie", formatSetCookie(c));
      return new Response(JSON.stringify({ ok: true, org_slug: nextSession.orgSlug, roles: nextSession.orgRoles }), { status: 200, headers });
    },

    /** @deprecated Prefer POST /api/auth/logout with same-origin CSRF headers. */
    logout: async (request: Request): Promise<Response> => {
      if (request.method === "POST" && !isSameOriginPost(request, appOrigin)) {
        return Response.json({ error: "csrf_rejected" }, { status: 403 });
      }
      const cookies = parseCookieHeader(request.headers.get("cookie"));
      const logoutUrl = new URL(`${issuer}/oidc/logout`);
      logoutUrl.searchParams.set("client_id", config.clientId);
      if (postLogoutRedirectUri) {
        logoutUrl.searchParams.set("post_logout_redirect_uri", postLogoutRedirectUri);
      }
      const headers = new Headers({ Location: logoutUrl.toString() });
      for (const c of clearSessionCookies(Object.keys(cookies), { cookieBase: config.cookieBase, secure })) {
        headers.append("Set-Cookie", formatSetCookie(c));
      }
      return new Response(null, { status: 302, headers });
    },

    account: async (request: Request): Promise<Response> => {
      const reqUrl = new URL(request.url);
      const rawReturnTo = reqUrl.searchParams.get("returnTo");
      const resolvedReturnTo =
        isValidRelativeReturnTo(rawReturnTo) && normalizedAppUrl
          ? `${normalizedAppUrl}${rawReturnTo}`
          : undefined;
      return Response.redirect(buildKlavoAccountPortalUrl(config, { returnTo: resolvedReturnTo }), 302);
    },

    org: async (request: Request): Promise<Response> => {
      const reqUrl = new URL(request.url);
      const orgSlug = reqUrl.searchParams.get("orgSlug") ?? undefined;
      if (orgSlug !== undefined && !ORG_SLUG_RE.test(orgSlug)) {
        return new Response("Invalid organization slug", { status: 400 });
      }
      const rawReturnTo = reqUrl.searchParams.get("returnTo");
      const resolvedReturnTo =
        isValidRelativeReturnTo(rawReturnTo) && normalizedAppUrl
          ? `${normalizedAppUrl}${rawReturnTo}`
          : undefined;
      return Response.redirect(buildKlavoOrgPortalUrl(config, { orgSlug, returnTo: resolvedReturnTo }), 302);
    },
  };

  return {
    ...handlers,
    GET: async (request: Request): Promise<Response> => {
      const action = new URL(request.url).pathname.replace(/\/+$/, "").split("/").pop();
      switch (action) {
        case "login":
          return handlers.login(request);
        case "signup":
          return handlers.signup(request);
        case "callback":
          return handlers.callback(request);
        case "logout":
          return handlers.logout(request);
        case "account":
          return handlers.account(request);
        case "org":
          return handlers.org(request);
        default:
          return new Response("Not Found", { status: 404 });
      }
    },
    POST: async (request: Request): Promise<Response> => {
      const action = new URL(request.url).pathname.replace(/\/+$/, "").split("/").pop();
      switch (action) {
        case "refresh":
          return handlers.refresh(request);
        case "switch-org":
          return handlers.switchOrg(request);
        case "logout":
          return handlers.logout(request);
        default:
          return new Response("Not Found", { status: 404 });
      }
    },
  };
}

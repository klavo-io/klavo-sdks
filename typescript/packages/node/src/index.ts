/**
 * @klavo-io/node — Zero-dependency Node.js SDK for Klavo.
 *
 * Includes:
 * - RS256 / ES256 RFC 9068 `at+jwt` verifier (mandatory audience, strict alg↔kty match, nbf check, 60s unknown-kid JWKS cooldown)
 * - Replay-protected `verifyKlavoWebhook()` (HMAC-SHA256 `timingSafeEqual`, multi-`v1` rotation, raw bytes, 300s default tolerance)
 * - Cached `KlavoM2MClient` (`client_credentials`)
 * - Headless `KlavoManagementClient` (`/api/v1/*` + path-segment guard + `syncClientPermissions`)
 */

import { createHmac, createPublicKey, timingSafeEqual, verify as nodeVerify, type KeyObject } from "node:crypto";

const DEFAULT_TIMEOUT_MS = 10_000;

export interface KlavoActor {
  sub: string;
  agentSlug?: string;
  clientId?: string;
}

export interface KlavoPrincipal {
  sub: string;
  iss: string;
  clientId: string;
  aud: string[];
  principalType: "user" | "client" | "delegated_agent" | string;
  isM2m: boolean;
  isDelegatedAgent: boolean;
  actor?: KlavoActor;
  jti?: string;
  scopes: string[];
  amr: string[];
  orgId?: string;
  orgSlug?: string;
  orgName?: string;
  orgRole?: string;
  orgRoles: string[];
  orgPermissions: string[];
  claims: Record<string, unknown>;
}

export interface JwkKey {
  kty: string;
  kid?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  alg?: string;
  use?: string;
}

export interface JwksDocument {
  keys: JwkKey[];
}

export interface KlavoVerifierOptions {
  issuer: string;
  audience: string | string[];
  jwksUri?: string;
  ttlMs?: number;
  unknownKidCooldownMs?: number;
  leewaySeconds?: number;
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  allowDelegatedAgents?: boolean;
  staticJwks?: JwksDocument;
  fetchImpl?: typeof fetch;
}

function decodeB64UrlJson(segment: string): Record<string, unknown> {
  const raw = Buffer.from(segment, "base64url").toString("utf8");
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object") throw new Error("Invalid JWT JSON segment.");
  return parsed as Record<string, unknown>;
}

function assertSafeUrl(rawUrl: string, label: string, allowInsecureHttp: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} URL must not include userinfo credentials.`);
  }
  if (parsed.protocol !== "https:" && !(allowInsecureHttp && parsed.protocol === "http:")) {
    throw new Error(`${label} URL must use HTTPS (set allowInsecureHttp: true for local development).`);
  }
  return parsed;
}

function encodePathSegment(value: string, name = "id"): string {
  if (
    !value ||
    value === "." ||
    value === ".." ||
    /[\/\\?#%\x00-\x1f\x7f]/.test(value)
  ) {
    throw new Error(`Invalid ${name} path segment.`);
  }
  return encodeURIComponent(value);
}

async function readJsonResponse<T = Record<string, unknown>>(resp: Response): Promise<T> {
  if (resp.status === 204) {
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return {} as T;
  }
  const text = await resp.text();
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`);
      }
      throw new Error("Expected JSON response from Klavo endpoint.");
    }
  }
  if (!resp.ok) {
    throw new Error(String(parsed.error_description ?? parsed.error ?? `HTTP ${resp.status}`));
  }
  return parsed as T;
}

export class KlavoVerifier {
  readonly issuer: string;
  readonly audiences: string[];
  private readonly explicitJwksUri?: string;
  private discoveredJwksUri?: string;
  private readonly ttlMs: number;
  private readonly unknownKidCooldownMs: number;
  private readonly leewaySeconds: number;
  private readonly timeoutMs: number;
  private readonly allowInsecureHttp: boolean;
  private readonly allowDelegatedAgents: boolean;
  private readonly fetchFn: typeof fetch;
  private readonly isStatic: boolean;
  private keys = new Map<string, { alg: "RS256" | "ES256"; key: KeyObject }>();
  private fetchedAt = 0;
  private lastForcedRefresh = 0;
  fetchCount = 0;

  constructor(options: KlavoVerifierOptions) {
    const audList = Array.isArray(options.audience) ? options.audience : [options.audience];
    if (!audList.length || audList.some((a) => !a || !a.trim())) {
      throw new Error("audience is mandatory and cannot be empty.");
    }
    this.allowInsecureHttp = options.allowInsecureHttp ?? false;
    const issuerUrl = assertSafeUrl(options.issuer, "issuer", this.allowInsecureHttp);
    this.issuer = issuerUrl.toString().replace(/\/+$/, "");
    this.audiences = audList;
    if (options.jwksUri) {
      this.explicitJwksUri = assertSafeUrl(options.jwksUri, "jwksUri", this.allowInsecureHttp).toString();
    }
    this.ttlMs = options.ttlMs ?? 300_000;
    this.unknownKidCooldownMs = options.unknownKidCooldownMs ?? 60_000;
    this.leewaySeconds = options.leewaySeconds ?? 30;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.allowDelegatedAgents = options.allowDelegatedAgents ?? true;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.isStatic = Boolean(options.staticJwks);
    if (options.staticJwks) {
      this.indexKeys(options.staticJwks);
      this.fetchedAt = Date.now();
    }
  }

  private indexKeys(doc: JwksDocument): void {
    const next = new Map<string, { alg: "RS256" | "ES256"; key: KeyObject }>();
    for (const jwk of doc.keys ?? []) {
      if (!jwk.kid) continue;
      if (jwk.use && jwk.use !== "sig") continue;
      if (jwk.kty === "RSA") {
        if (jwk.alg && jwk.alg !== "RS256") continue;
        next.set(jwk.kid, {
          alg: "RS256",
          key: createPublicKey({ key: jwk as unknown as Record<string, unknown>, format: "jwk" }),
        });
      } else if (jwk.kty === "EC" && jwk.crv === "P-256") {
        if (jwk.alg && jwk.alg !== "ES256") continue;
        next.set(jwk.kid, {
          alg: "ES256",
          key: createPublicKey({ key: jwk as unknown as Record<string, unknown>, format: "jwk" }),
        });
      }
    }
    this.keys = next;
  }

  private async fetchKeys(forceRediscover = false): Promise<void> {
    this.fetchCount += 1;
    let targetUri = this.explicitJwksUri ?? (forceRediscover ? undefined : this.discoveredJwksUri);
    if (!targetUri) {
      const discResp = await this.fetchFn(`${this.issuer}/.well-known/openid-configuration`, {
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      const disc = await readJsonResponse<{ jwks_uri?: string }>(discResp);
      if (!disc.jwks_uri) throw new Error("Discovery document missing jwks_uri.");
      const safeJwks = assertSafeUrl(disc.jwks_uri, "discovered jwks_uri", this.allowInsecureHttp);
      if (safeJwks.origin !== new URL(this.issuer).origin) {
        throw new Error("Discovered jwks_uri origin does not match issuer origin.");
      }
      this.discoveredJwksUri = safeJwks.toString();
      targetUri = this.discoveredJwksUri;
    }
    const resp = await this.fetchFn(targetUri, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const doc = await readJsonResponse<JwksDocument>(resp);
    this.indexKeys(doc);
    this.fetchedAt = Date.now();
  }

  private async getKey(kid: string): Promise<{ alg: "RS256" | "ES256"; key: KeyObject }> {
    const now = Date.now();
    const expired = this.keys.size === 0 || now - this.fetchedAt >= this.ttlMs;
    if (!this.isStatic && expired) {
      this.lastForcedRefresh = now;
      await this.fetchKeys(true);
      const refreshedHit = this.keys.get(kid);
      if (refreshedHit) return refreshedHit;
      throw new Error(`Unknown signing key id '${kid}'.`);
    }
    const hit = this.keys.get(kid);
    if (hit) return hit;

    // 60s unknown-kid cooldown DDoS guard
    if (!this.isStatic && now - this.lastForcedRefresh >= this.unknownKidCooldownMs) {
      this.lastForcedRefresh = now;
      await this.fetchKeys(true);
      const refreshedHit = this.keys.get(kid);
      if (refreshedHit) return refreshedHit;
    }
    throw new Error(`Unknown signing key id '${kid}'.`);
  }

  async verifyAccessToken(token: string): Promise<KlavoPrincipal> {
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("Malformed JWT.");
    const [headerB64, payloadB64, sigB64] = parts;
    const header = decodeB64UrlJson(headerB64);

    const headerAlg = header.alg;
    if (headerAlg !== "RS256" && headerAlg !== "ES256") {
      throw new Error(`Disallowed JWT algorithm '${String(headerAlg)}'; expected RS256 or ES256.`);
    }
    if (header.typ !== "at+jwt") {
      throw new Error(`Invalid JWT typ '${String(header.typ)}'; expected 'at+jwt' (ID tokens rejected).`);
    }
    const kid = typeof header.kid === "string" ? header.kid : "";
    if (!kid) throw new Error("JWT header is missing required 'kid'.");

    const entry = await this.getKey(kid);
    if (headerAlg !== entry.alg) {
      throw new Error(`JWT algorithm mismatch for kid '${kid}': expected '${entry.alg}', got '${headerAlg}'.`);
    }
    const sigOk =
      entry.alg === "RS256"
        ? nodeVerify(
            "RSA-SHA256",
            Buffer.from(`${headerB64}.${payloadB64}`),
            entry.key,
            Buffer.from(sigB64, "base64url")
          )
        : nodeVerify(
            "sha256",
            Buffer.from(`${headerB64}.${payloadB64}`),
            { key: entry.key, dsaEncoding: "ieee-p1363" },
            Buffer.from(sigB64, "base64url")
          );
    if (!sigOk) throw new Error("Invalid JWT signature.");

    const claims = decodeB64UrlJson(payloadB64);
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== "number" || claims.exp + this.leewaySeconds < nowSec) {
      throw new Error("Access token has expired.");
    }
    if (claims.nbf !== undefined) {
      if (typeof claims.nbf !== "number" || nowSec + this.leewaySeconds < claims.nbf) {
        throw new Error("Access token is not yet valid.");
      }
    }
    if (typeof claims.iat !== "number" || typeof claims.sub !== "string") {
      throw new Error("JWT missing required claims.");
    }
    if (typeof claims.iss !== "string" || claims.iss.replace(/\/+$/, "") !== this.issuer) {
      throw new Error("JWT issuer mismatch.");
    }

    const tokenAud = Array.isArray(claims.aud)
      ? claims.aud.map(String)
      : typeof claims.aud === "string"
        ? [claims.aud]
        : [];
    if (!tokenAud.some((a) => this.audiences.includes(a))) {
      throw new Error("JWT audience mismatch.");
    }

    const principalType = String(claims.principal_type ?? "user");
    const scopes = typeof claims.scope === "string" ? claims.scope.split(/\s+/).filter(Boolean) : [];
    const orgRoles = Array.isArray(claims.org_roles)
      ? claims.org_roles.map(String)
      : typeof claims.org_role === "string"
        ? [claims.org_role]
        : [];
    const orgPermissions = Array.isArray(claims.org_permissions)
      ? claims.org_permissions.map(String)
      : [];
    const rawAct =
      claims.act && typeof claims.act === "object" && !Array.isArray(claims.act)
        ? (claims.act as Record<string, unknown>)
        : undefined;
    const actor: KlavoActor | undefined =
      rawAct && typeof rawAct.sub === "string"
        ? {
            sub: rawAct.sub,
            agentSlug: typeof rawAct.agent_slug === "string" ? rawAct.agent_slug : undefined,
            clientId: typeof rawAct.client_id === "string" ? rawAct.client_id : undefined,
          }
        : undefined;
    const isDelegatedAgent = principalType === "delegated_agent" || actor !== undefined;
    if (!this.allowDelegatedAgents && isDelegatedAgent) {
      throw new Error("Delegated agent access tokens are not permitted for this resource.");
    }

    return {
      sub: claims.sub,
      iss: claims.iss,
      clientId: String(claims.client_id ?? ""),
      aud: tokenAud,
      principalType,
      isM2m: principalType === "client",
      isDelegatedAgent,
      actor,
      jti: typeof claims.jti === "string" ? claims.jti : undefined,
      scopes,
      amr: Array.isArray(claims.amr) ? claims.amr.map(String) : [],
      orgId: typeof claims.org_id === "string" ? claims.org_id : undefined,
      orgSlug: typeof claims.org_slug === "string" ? claims.org_slug : undefined,
      orgName: typeof claims.org_name === "string" ? claims.org_name : undefined,
      orgRole: typeof claims.org_role === "string" ? claims.org_role : undefined,
      orgRoles,
      orgPermissions,
      claims,
    };
  }
}

export function verifyKlavoWebhook(
  payload: string | Buffer | Uint8Array,
  headers: Record<string, string | string[] | undefined>,
  secret: string,
  options?: { toleranceSeconds?: number; nowTimestamp?: number }
): Record<string, unknown> {
  if (!secret) throw new Error("Webhook signing secret is required.");
  const tolerance = options?.toleranceSeconds ?? 300;
  let sigHeader = "";
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "x-klavo-signature" && typeof v === "string") {
      sigHeader = v;
      break;
    }
  }
  if (!sigHeader) throw new Error("Missing X-Klavo-Signature header.");

  let tsStr = "";
  const v1Signatures: string[] = [];
  for (const segment of sigHeader.split(",")) {
    const eq = segment.indexOf("=");
    if (eq === -1) continue;
    const key = segment.slice(0, eq).trim();
    const val = segment.slice(eq + 1).trim();
    if (key === "t") {
      tsStr = val;
    } else if (key === "v1" && val) {
      v1Signatures.push(val);
    }
  }
  if (!/^[0-9]+$/.test(tsStr) || v1Signatures.length === 0) {
    throw new Error("Malformed X-Klavo-Signature header; expected t=<ts>,v1=<hex>.");
  }

  const ts = Number(tsStr);
  const nowSec = options?.nowTimestamp ?? Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > tolerance) {
    throw new Error("Webhook timestamp outside replay tolerance window.");
  }

  const rawBytes =
    typeof payload === "string"
      ? Buffer.from(payload, "utf8")
      : Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
  const expectedHex = createHmac("sha256", secret)
    .update(`${tsStr}.`)
    .update(rawBytes)
    .digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  const matched = v1Signatures.some((cand) => {
    const candBuf = Buffer.from(cand, "utf8");
    return expectedBuf.length === candBuf.length && timingSafeEqual(expectedBuf, candBuf);
  });
  if (!matched) {
    throw new Error("Invalid X-Klavo-Signature digest.");
  }

  const obj = JSON.parse(rawBytes.toString("utf8"));
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("Webhook body must be a JSON object.");
  }
  return obj as Record<string, unknown>;
}

export class KlavoM2MClient {
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly resource?: string;
  private readonly scope?: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private token: string | null = null;
  private expiresAt = 0;

  constructor(options: {
    issuer: string;
    clientId: string;
    clientSecret: string;
    resource?: string;
    scope?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  }) {
    this.issuer = options.issuer.replace(/\/+$/, "");
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
    this.resource = options.resource;
    this.scope = options.scope;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async getAccessToken(forceRefresh = false): Promise<string> {
    if (!forceRefresh && this.token && Date.now() < this.expiresAt - 30_000) {
      return this.token;
    }
    const body = new URLSearchParams({ grant_type: "client_credentials" });
    if (this.resource) body.set("resource", this.resource);
    if (this.scope) body.set("scope", this.scope);
    const basic = Buffer.from(`${this.clientId}:${this.clientSecret}`).toString("base64");
    const resp = await this.fetchFn(`${this.issuer}/oidc/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${basic}`,
      },
      body,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const data = await readJsonResponse<Record<string, unknown>>(resp);
    this.token = String(data.access_token);
    this.expiresAt = Date.now() + Number(data.expires_in ?? 3600) * 1000;
    return this.token;
  }
}

export class KlavoManagementClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: {
    issuer: string;
    consoleUrl?: string;
    apiKey: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  }) {
    this.baseUrl = (options.consoleUrl ?? options.issuer).replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async request<T = Record<string, unknown>>(method: string, path: string, body?: unknown): Promise<T> {
    if (!path.startsWith("/") || path.startsWith("//")) {
      throw new Error("Management API path must start with a single '/'.");
    }
    const resp = await this.fetchFn(`${this.baseUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return readJsonResponse<T>(resp);
  }

  listClients() {
    return this.request("GET", "/api/v1/clients/");
  }

  createClient(payload: Record<string, unknown>) {
    return this.request("POST", "/api/v1/clients/", payload);
  }

  updateClient(clientId: string, payload: Record<string, unknown>) {
    return this.request("PATCH", `/api/v1/clients/${encodePathSegment(clientId, "clientId")}/`, payload);
  }

  syncClientPermissions(
    clientId: string,
    permissions: Array<string | { key: string; label?: string; description?: string }>
  ) {
    return this.updateClient(clientId, { defined_permissions: permissions });
  }

  listAgents() {
    return this.request("GET", "/api/v1/agents/");
  }

  getAgent(agentId: string) {
    return this.request("GET", `/api/v1/agents/${encodePathSegment(agentId, "agentId")}/`);
  }

  createAgent(payload: Record<string, unknown>) {
    return this.request("POST", "/api/v1/agents/", payload);
  }

  updateAgent(agentId: string, payload: Record<string, unknown>) {
    return this.request("PATCH", `/api/v1/agents/${encodePathSegment(agentId, "agentId")}/`, payload);
  }

  rotateAgentSecret(agentId: string) {
    return this.request("POST", `/api/v1/agents/${encodePathSegment(agentId, "agentId")}/rotate-secret/`);
  }

  revokeAgent(agentId: string) {
    return this.request("DELETE", `/api/v1/agents/${encodePathSegment(agentId, "agentId")}/`);
  }

  listKeys() {
    return this.request("GET", "/api/v1/keys/");
  }

  createKey(payload?: { algorithm?: "RS256" | "ES256"; kid?: string; rsa_bits?: number }) {
    return this.request("POST", "/api/v1/keys/", payload ?? { algorithm: "RS256" });
  }

  promoteKey(kid: string, retireGraceSeconds = 172800) {
    return this.request("POST", `/api/v1/keys/${encodePathSegment(kid, "kid")}/promote/`, {
      retire_grace_seconds: retireGraceSeconds,
    });
  }

  retireKey(kid: string, graceSeconds = 172800) {
    return this.request("POST", `/api/v1/keys/${encodePathSegment(kid, "kid")}/retire/`, {
      grace_seconds: graceSeconds,
    });
  }

  revokeKey(kid: string) {
    return this.request("POST", `/api/v1/keys/${encodePathSegment(kid, "kid")}/revoke/`);
  }

  listToolProviders() {
    return this.request("GET", "/api/v1/vault/providers/");
  }

  createToolProvider(payload: Record<string, unknown>) {
    return this.request("POST", "/api/v1/vault/providers/", payload);
  }

  updateToolProvider(providerId: string, payload: Record<string, unknown>) {
    return this.request("PATCH", `/api/v1/vault/providers/${encodePathSegment(providerId, "providerId")}/`, payload);
  }

  deleteToolProvider(providerId: string) {
    return this.request("DELETE", `/api/v1/vault/providers/${encodePathSegment(providerId, "providerId")}/`);
  }

  listOrganizationDomains(orgId: string) {
    return this.request("GET", `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/domains/`);
  }

  addOrganizationDomain(orgId: string, domain: string) {
    return this.request("POST", `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/domains/`, { domain });
  }

  verifyOrganizationDomain(orgId: string, domainId: string) {
    return this.request(
      "POST",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/domains/${encodePathSegment(domainId, "domainId")}/verify/`
    );
  }

  listSsoConnections(orgId: string) {
    return this.request("GET", `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/sso-connections/`);
  }

  createSsoConnection(orgId: string, payload: Record<string, unknown>) {
    return this.request(
      "POST",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/sso-connections/`,
      payload
    );
  }

  listScimDirectories(orgId: string) {
    return this.request("GET", `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/scim-directories/`);
  }

  createScimDirectory(orgId: string, payload: Record<string, unknown>) {
    return this.request(
      "POST",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/scim-directories/`,
      payload
    );
  }

  updateScimDirectory(orgId: string, dirId: string, payload: Record<string, unknown>) {
    return this.request(
      "PATCH",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/scim-directories/${encodePathSegment(dirId, "dirId")}/`,
      payload
    );
  }

  deleteScimDirectory(orgId: string, dirId: string) {
    return this.request(
      "DELETE",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/scim-directories/${encodePathSegment(dirId, "dirId")}/`
    );
  }

  rotateScimDirectoryToken(orgId: string, dirId: string, graceHours = 24) {
    return this.request(
      "POST",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/scim-directories/${encodePathSegment(dirId, "dirId")}/rotate-token/`,
      { grace_hours: graceHours }
    );
  }

  listScimDirectoryLogs(orgId: string, dirId: string) {
    return this.request(
      "GET",
      `/api/v1/organizations/${encodePathSegment(orgId, "orgId")}/scim-directories/${encodePathSegment(dirId, "dirId")}/logs/`
    );
  }

  verifyAuditChain() {
    return this.request("GET", "/api/v1/audit-logs/verify/");
  }

  listSiemStreams() {
    return this.request("GET", "/api/v1/siem-streams/");
  }

  createSiemStream(payload: Record<string, unknown>) {
    return this.request("POST", "/api/v1/siem-streams/", payload);
  }

  exportUserGdprData(userId: string) {
    return this.request("GET", `/api/v1/users/${encodePathSegment(userId, "userId")}/gdpr-export/`);
  }

  eraseUserGdprData(userId: string, confirmEmail: string, reason = "") {
    return this.request("POST", `/api/v1/users/${encodePathSegment(userId, "userId")}/gdpr-erase/`, {
      confirm_email: confirmEmail,
      reason,
    });
  }

  getLicense() {
    return this.request("GET", "/api/v1/license/");
  }

  activateLicense(licenseKey: string) {
    return this.request("PUT", "/api/v1/license/", { license_key: licenseKey });
  }

  removeLicense() {
    return this.request("DELETE", "/api/v1/license/");
  }

  getBillingUsage(period?: string) {
    const qs = period ? `?period=${encodeURIComponent(period)}` : "";
    return this.request("GET", `/api/v1/billing/usage/${qs}`);
  }
}

export class KlavoAgentClient {
  private readonly issuer: string;
  private readonly consoleUrl: string;
  private readonly agentSecret: string;
  private readonly defaultResource?: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: {
    issuer: string;
    consoleUrl?: string;
    agentSecret: string;
    defaultResource?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  }) {
    if (!options.agentSecret || !options.agentSecret.startsWith("klavo_agent_")) {
      throw new Error("agentSecret must be a valid klavo_agent_* workload credential.");
    }
    this.issuer = options.issuer.replace(/\/+$/, "");
    this.consoleUrl = (options.consoleUrl ?? options.issuer).replace(/\/+$/, "");
    this.agentSecret = options.agentSecret;
    this.defaultResource = options.defaultResource;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async exchangeToken(
    subjectToken: string,
    opts?: { resource?: string; scopes?: string | string[] }
  ): Promise<Record<string, unknown>> {
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: subjectToken,
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      actor_token: this.agentSecret,
      actor_token_type: "urn:ietf:params:oauth:token-type:api_key",
    });
    const resource = opts?.resource ?? this.defaultResource;
    if (resource) body.set("resource", resource);
    if (opts?.scopes) {
      body.set("scope", Array.isArray(opts.scopes) ? opts.scopes.join(" ") : opts.scopes);
    }
    const resp = await this.fetchFn(`${this.issuer}/oidc/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return readJsonResponse<Record<string, unknown>>(resp);
  }

  async getToolToken(opts: {
    subjectToken: string;
    provider: string;
    scopes?: string[];
  }): Promise<Record<string, unknown>> {
    const payload: Record<string, unknown> = {
      subject_token: opts.subjectToken,
      provider: opts.provider,
    };
    if (opts.scopes) payload.scopes = opts.scopes;
    const resp = await this.fetchFn(`${this.consoleUrl}/api/v1/vault/tokens/`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.agentSecret}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return readJsonResponse<Record<string, unknown>>(resp);
  }
}

export { createKlavoMcpAuth, type KlavoMcpAuth, type KlavoMcpAuthOptions } from "./mcp.js";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createHmac, createSign, generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { KlavoClient, generatePkcePair } from "@klavo-io/js";
import {
  KlavoProvider,
  OrganizationSwitcher,
  RequirePermission,
  useKlavo,
} from "@klavo-io/react";
import {
  MAX_COOKIE_HEADER_BYTES,
  buildCompactSessionFromTokens,
  buildKlavoAccountPortalUrl,
  buildKlavoOrgPortalUrl,
  clearSessionCookies,
  createKlavoRouteHandlers,
  formatSetCookie,
  getKlavoPrincipal,
  klavoMiddleware,
  requireKlavoPermission,
  sealSessionCookies,
  unsealSessionCookies,
  type KlavoSessionPayload,
} from "@klavo-io/nextjs";
import { KlavoManagementClient, KlavoVerifier, verifyKlavoWebhook } from "@klavo-io/node";
import { detectFramework, pushPermissions } from "@klavo-io/cli";

const ISSUER = "https://auth.klavo.test";
const AUD = "https://api.acme.test/v1";

function createTestRsa(kid = "kid-1") {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" }) as Record<string, string>;
  return {
    privateKey,
    jwks: {
      keys: [{ kty: "RSA", kid, alg: "RS256", use: "sig", n: jwk.n, e: jwk.e }],
    },
  };
}

function signJwt(
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"],
  payload: Record<string, unknown>,
  header: Record<string, unknown> = { alg: "RS256", typ: "at+jwt", kid: "kid-1" }
) {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signer = createSign("RSA-SHA256");
  signer.update(`${h}.${p}`);
  signer.end();
  const s = signer.sign(privateKey).toString("base64url");
  return `${h}.${p}.${s}`;
}

class MemoryStorage implements Storage {
  private map = new Map<string, string>();
  get length() {
    return this.map.size;
  }
  clear() {
    this.map.clear();
  }
  getItem(k: string) {
    return this.map.get(k) ?? null;
  }
  key(index: number) {
    return Array.from(this.map.keys())[index] ?? null;
  }
  removeItem(k: string) {
    this.map.delete(k);
  }
  setItem(k: string, v: string) {
    this.map.set(k, v);
  }
}

describe("@klavo-io/nextjs AES-256-GCM chunked cookies", () => {
  it("round-trips a 5KB+ session across <=3800B chunks, rejects tampering, enforces >=32-char secrets, and clears stale trailing chunks", async () => {
    const secret = "super-secret-nextjs-cookie-key-at-least-32-chars!";
    const permissions = Array.from({ length: 50 }, (_, i) => `billing.invoices:action_${String(i).padStart(2, "0")}_extended`);
    const payload: KlavoSessionPayload = {
      accessToken: "eyJhbGciOiJSUzI1NiIsInR5cCI6ImF0K2p3dCJ9." + "A".repeat(2900) + ".sig",
      refreshToken: "r".repeat(96),
      expiresAt: Date.now() + 3_600_000,
      user: {
        sub: "user-uuid-1234",
        email: "very.long.enterprise.executive.address@subsidiary.global-acme.example.com",
        email_verified: true,
        name: "Executive Enterprise Member " + "X".repeat(200),
      },
      orgId: "org-uuid-1234",
      orgSlug: "global-acme",
      orgRole: "owner",
      orgRoles: ["owner", "billing_ops", "auditor"],
      orgPermissions: permissions,
      scopes: ["openid", "profile", "email", "organizations", "offline_access"],
    };

    const rawSize = JSON.stringify(payload).length;
    expect(rawSize).toBeGreaterThan(5000);

    await expect(sealSessionCookies(payload, "too-short-secret-123456")).rejects.toThrow(/32 characters/);

    const cookies = await sealSessionCookies(payload, secret, { secure: true });
    expect(cookies.length).toBeGreaterThanOrEqual(2);

    const cookieMap: Record<string, string> = {};
    for (const c of cookies) {
      const header = formatSetCookie(c);
      expect(Buffer.byteLength(header, "utf8")).toBeLessThanOrEqual(MAX_COOKIE_HEADER_BYTES);
      expect(header).toContain("HttpOnly");
      expect(header).toContain("SameSite=Lax");
      expect(header).toContain("Secure");
      cookieMap[c.name] = c.value;
    }

    const decoded = await unsealSessionCookies(cookieMap, secret);
    expect(decoded).toEqual(payload);

    // Missing chunk rejected
    const missingMap = { ...cookieMap };
    delete missingMap["klavo_session.1"];
    expect(await unsealSessionCookies(missingMap, secret)).toBeNull();

    // Tampered chunk rejected by AEAD auth tag
    const tamperedMap = { ...cookieMap, "klavo_session.0": cookieMap["klavo_session.0"].slice(0, -2) + "AA" };
    expect(await unsealSessionCookies(tamperedMap, secret)).toBeNull();

    // Rotating to a smaller session deterministically expires stale trailing chunks
    const smallPayload: KlavoSessionPayload = {
      accessToken: "short-tok",
      expiresAt: Date.now() + 900_000,
      user: { sub: "user-uuid-1234" },
    };
    const rotated = await sealSessionCookies(smallPayload, secret, {
      secure: true,
      existingCookieNames: Object.keys(cookieMap),
    });
    const staleDeletion = rotated.find((c) => c.name === "klavo_session.1");
    expect(staleDeletion).toBeDefined();
    expect(staleDeletion?.options.maxAge).toBe(0);

    const cleared = clearSessionCookies(Object.keys(cookieMap));
    expect(cleared.every((c) => c.options.maxAge === 0)).toBe(true);

    // Preserves existing user/refreshToken when refresh omits id_token/refresh_token
    const mkJwt = (claims: Record<string, unknown>) =>
      `e30.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;
    const merged = buildCompactSessionFromTokens(
      { access_token: mkJwt({ sub: "user-uuid-1234", org_slug: "globex" }), expires_in: 600 },
      payload
    );
    expect(merged.refreshToken).toBe(payload.refreshToken);
    expect(merged.user.email).toBe(payload.user.email);
    expect(merged.orgSlug).toBe("globex");
  });
});

describe("@klavo-io/js PKCE, post-lock refresh dedup, stale lease recovery & RFC 9207/nonce", () => {
  it("computes RFC 7636 S256 PKCE challenge", async () => {
    const pair = await generatePkcePair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    expect(pair.challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("deduplicates concurrent refreshes across tabs and recovers expired >15s stale lock", async () => {
    const storage = new MemoryStorage();
    storage.setItem(
      "klavo_tokens_spa-1",
      JSON.stringify({
        accessToken: "expired-tok",
        refreshToken: "rt-1",
        expiresAt: Date.now() - 10_000,
      })
    );
    // Simulate crashed tab leaving a stale lock older than 15s
    storage.setItem(
      "klavo_refresh_lock_spa-1",
      JSON.stringify({ ownerNonce: "crashed-tab", expiresAt: Date.now() - 16_000 })
    );

    let tokenCalls = 0;
    const mockFetch: typeof fetch = async () => {
      tokenCalls += 1;
      await new Promise((r) => setTimeout(r, 40));
      return new Response(
        JSON.stringify({
          access_token: `fresh-tok-${tokenCalls}`,
          refresh_token: `rt-${tokenCalls + 1}`,
          expires_in: 3600,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    const tab1 = new KlavoClient({ issuer: ISSUER, clientId: "spa-1", redirectUri: "http://localhost/cb", storage, fetchImpl: mockFetch });
    const tab2 = new KlavoClient({ issuer: ISSUER, clientId: "spa-1", redirectUri: "http://localhost/cb", storage, fetchImpl: mockFetch });

    // Disable navigator.locks so we explicitly test the localStorage CAS + TTL fallback path
    const origNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { value: undefined, configurable: true });
    try {
      const [t1, t2] = await Promise.all([tab1.getAccessToken(), tab2.getAccessToken()]);
      expect(t1).toBe("fresh-tok-1");
      expect(t2).toBe("fresh-tok-1");
      expect(tokenCalls).toBe(1);
    } finally {
      if (origNav) Object.defineProperty(globalThis, "navigator", origNav);
      tab1.close();
      tab2.close();
    }
  });

  it("validates RFC 9207 iss, id_token nonce, and orgSlug allowlist", async () => {
    const storage = new MemoryStorage();
    const client = new KlavoClient({
      issuer: ISSUER,
      clientId: "spa-sec",
      redirectUri: "http://localhost/cb",
      storage,
      fetchImpl: async () => {
        const idToken = `e30.${Buffer.from(JSON.stringify({ sub: "u1", nonce: "wrong-nonce" })).toString("base64url")}.sig`;
        return new Response(JSON.stringify({ access_token: "at", id_token: idToken }), { status: 200 });
      },
    });
    const authUrl = new URL(await client.buildAuthorizeUrl({ state: "st-1", nonce: "n-1" }));
    expect(authUrl.searchParams.get("nonce")).toBe("n-1");
    await expect(
      client.handleRedirectCallback("http://localhost/cb?code=c&state=st-1&iss=https://evil.example")
    ).rejects.toThrow(/issuer/i);
    await expect(
      client.handleRedirectCallback(`http://localhost/cb?code=c&state=st-1&iss=${encodeURIComponent(ISSUER)}`)
    ).rejects.toThrow(/nonce/i);
    expect(() => client.getOrgPortalUrl("../escape")).toThrow(/Invalid organization/i);
    await expect(client.switchOrganization("../escape")).rejects.toThrow(/Invalid organization/i);
    client.close();
  });
});

describe("@klavo-io/node verifier, kid cooldown, management guards & webhook verification", () => {
  it("accepts valid at+jwt and rejects id_token, wrong aud, alg=none, expired, future nbf, and enc keys", async () => {
    const { privateKey, jwks } = createTestRsa("kid-1");
    const encJwk = { ...jwks.keys[0], kid: "kid-enc", use: "enc" };
    const verifier = new KlavoVerifier({
      issuer: ISSUER,
      audience: AUD,
      staticJwks: { keys: [jwks.keys[0], encJwk] },
    });
    const now = Math.floor(Date.now() / 1000);

    const valid = signJwt(privateKey, {
      iss: ISSUER,
      sub: "u-1",
      aud: AUD,
      client_id: "c-1",
      org_role: "owner",
      org_roles: ["owner"],
      org_permissions: ["orders:write"],
      iat: now,
      nbf: now - 5,
      exp: now + 900,
    });
    const principal = await verifier.verifyAccessToken(valid);
    expect(principal.orgPermissions).toEqual(["orders:write"]);

    const futureNbf = signJwt(privateKey, { iss: ISSUER, sub: "u-1", aud: AUD, iat: now, nbf: now + 600, exp: now + 900 });
    await expect(verifier.verifyAccessToken(futureNbf)).rejects.toThrow(/not yet valid/i);

    const encSigned = signJwt(privateKey, { iss: ISSUER, sub: "u-1", aud: AUD, iat: now, exp: now + 300 }, { alg: "RS256", typ: "at+jwt", kid: "kid-enc" });
    await expect(verifier.verifyAccessToken(encSigned)).rejects.toThrow(/Unknown signing key/i);

    const idTok = signJwt(privateKey, { iss: ISSUER, sub: "u-1", aud: AUD, iat: now, exp: now + 300 }, { alg: "RS256", typ: "JWT", kid: "kid-1" });
    await expect(verifier.verifyAccessToken(idTok)).rejects.toThrow(/at\+jwt/);

    const badAud = signJwt(privateKey, { iss: ISSUER, sub: "u-1", aud: "https://evil.api", iat: now, exp: now + 300 });
    await expect(verifier.verifyAccessToken(badAud)).rejects.toThrow(/audience/i);

    const algNone = `${Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ iss: ISSUER, sub: "u-1", aud: AUD, iat: now, exp: now + 300 })).toString("base64url")}.`;
    await expect(verifier.verifyAccessToken(algNone)).rejects.toThrow(/RS256/);

    const expired = signJwt(privateKey, { iss: ISSUER, sub: "u-1", aud: AUD, iat: now - 600, exp: now - 120 });
    await expect(verifier.verifyAccessToken(expired)).rejects.toThrow(/expired/i);

    expect(() => new KlavoVerifier({ issuer: "http://insecure.example", audience: AUD })).toThrow(/HTTPS/);
  });

  it("enforces 60s unknown-kid JWKS refetch cooldown and blocks cross-origin discovered jwks_uri", async () => {
    const { privateKey, jwks } = createTestRsa("known-1");
    const mockFetch: typeof fetch = async (url) => {
      if (String(url).includes("openid-configuration")) {
        return new Response(JSON.stringify({ jwks_uri: `${ISSUER}/.well-known/jwks.json` }), { status: 200 });
      }
      return new Response(JSON.stringify(jwks), { status: 200 });
    };
    const verifier = new KlavoVerifier({
      issuer: ISSUER,
      audience: AUD,
      jwksUri: `${ISSUER}/.well-known/jwks.json`,
      unknownKidCooldownMs: 60_000,
      fetchImpl: mockFetch,
    });
    const now = Math.floor(Date.now() / 1000);
    const ghost = signJwt(privateKey, { iss: ISSUER, sub: "u", aud: AUD, iat: now, exp: now + 300 }, { alg: "RS256", typ: "at+jwt", kid: "ghost-99" });
    for (let i = 0; i < 4; i++) {
      await expect(verifier.verifyAccessToken(ghost)).rejects.toThrow(/Unknown signing key/);
    }
    expect(verifier.fetchCount).toBe(1);

    const evilDisc = new KlavoVerifier({
      issuer: ISSUER,
      audience: AUD,
      fetchImpl: async () =>
        new Response(JSON.stringify({ jwks_uri: "https://attacker.example/jwks.json" }), { status: 200 }),
    });
    await expect(evilDisc.verifyAccessToken(ghost)).rejects.toThrow(/origin/i);
  });

  it("rejects path traversal and handles 204/HTML error responses in KlavoManagementClient", async () => {
    const mgmt = new KlavoManagementClient({
      issuer: ISSUER,
      apiKey: "klavo_mgmt_12345678_secret",
      fetchImpl: async (url) => {
        if (String(url).includes("/html-err")) return new Response("<html>Bad Gateway</html>", { status: 502 });
        return new Response(null, { status: 204 });
      },
    });
    expect(() => mgmt.getAgent("..")).toThrow(/Invalid agentId/i);
    expect(() => mgmt.updateClient("a/b", {})).toThrow(/Invalid clientId/i);
    await expect(mgmt.request("GET", "/html-err")).rejects.toThrow(/502.*Bad Gateway/);
    await expect(mgmt.deleteToolProvider("prov-1")).resolves.toEqual({});
  });

  it("verifies X-Klavo-Signature with multi-v1 rotation, raw Buffer bytes, and rejects replays >300s old", () => {
    const secret = "whsec_node_test";
    const body = Buffer.from(JSON.stringify({ event: "user.created" }), "utf8");
    const now = 1_750_000_000;
    const sig = createHmac("sha256", secret).update(`${now}.`).update(body).digest("hex");
    expect(
      verifyKlavoWebhook(body, { "x-klavo-signature": `t=${now},v1=0000,v1=${sig}` }, secret, { nowTimestamp: now + 30 })
    ).toEqual({ event: "user.created" });
    expect(() =>
      verifyKlavoWebhook(body, { "x-klavo-signature": `t=${now},v1=${sig}` }, secret, { nowTimestamp: now + 301 })
    ).toThrow(/tolerance/);
  });
});

describe("@klavo-io/cli framework detection & permission push", () => {
  it("detects Next.js and pushes klavo.permissions.json", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-io-cli-"));
    fs.writeFileSync(path.join(tmp, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0" } }));
    expect(detectFramework(tmp)).toBe("nextjs");

    const permsFile = path.join(tmp, "klavo.permissions.json");
    fs.writeFileSync(permsFile, JSON.stringify({ permissions: [{ key: "invoices:read", label: "Read invoices" }] }));

    let receivedBody = "";
    const mockFetch: typeof fetch = async (_url, init) => {
      receivedBody = String(init?.body ?? "");
      return new Response(JSON.stringify({ client: { id: "c1" } }), { status: 200 });
    };
    await pushPermissions({
      issuer: ISSUER,
      apiKey: "klavo_mgmt_abc_123",
      clientId: "c1",
      filePath: permsFile,
      fetchImpl: mockFetch,
    });
    expect(JSON.parse(receivedBody).defined_permissions[0].key).toBe("invoices:read");
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe("@klavo-io/node ES256 IEEE-P1363 & cross-alg confusion defense", () => {
  it("verifies ES256 at+jwt and rejects RS256<->ES256 kid mismatch", async () => {
    const { generateKeyPairSync, sign } = await import("node:crypto");
    const ecPair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecJwk = { ...ecPair.publicKey.export({ format: "jwk" }), kid: "es-1", alg: "ES256", use: "sig" };
    const { privateKey: rsaPriv, jwks: rsaJwks } = createTestRsa("rsa-1");

    const verifier = new KlavoVerifier({
      issuer: ISSUER,
      audience: AUD,
      staticJwks: { keys: [ecJwk as any, ...rsaJwks.keys] },
    });

    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "at+jwt", kid: "es-1" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ iss: ISSUER, sub: "u-es", aud: AUD, iat: now, exp: now + 300 })).toString("base64url");
    const sig = sign("sha256", Buffer.from(`${header}.${payload}`), {
      key: ecPair.privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url");

    const principal = await verifier.verifyAccessToken(`${header}.${payload}.${sig}`);
    expect(principal.sub).toBe("u-es");

    // Cross-alg confusion: RS256 token claiming ES256 kid rejected
    const bad = signJwt(
      rsaPriv,
      { iss: ISSUER, sub: "u-es", aud: AUD, iat: now, exp: now + 300 },
      { alg: "RS256", typ: "at+jwt", kid: "es-1" }
    );
    await expect(verifier.verifyAccessToken(bad)).rejects.toThrow(/mismatch/i);
  });
});

describe("@klavo-io/react & @klavo-io/nextjs canonical v1 APIs and security hardening", () => {
  it("renders flat <KlavoProvider> props with unified useKlavo(), RequirePermission, and OrganizationSwitcher", () => {
    const storage = new MemoryStorage();
    const client = new KlavoClient({
      issuer: ISSUER,
      clientId: "spa-web",
      redirectUri: "http://localhost:5173/callback",
      storage,
      fetchImpl: async () => new Response("{}", { status: 200 }),
    });
    storage.setItem(
      "klavo_tokens_spa-web",
      JSON.stringify({
        accessToken: "fake.at.jwt",
        expiresAt: Date.now() + 60_000,
        claims: {
          sub: "user-46",
          email: "dev@klavo.io",
          org_slug: "acme-corp",
          org_role: "admin",
          org_roles: ["admin"],
          org_permissions: ["orders:read"],
        },
      })
    );

    function Probe() {
      const { user, principal, hasPermission, activeOrgSlug } = useKlavo();
      return createElement(
        "div",
        null,
        `${user?.email ?? ""}|${String(principal?.org_slug ?? "")}|${activeOrgSlug ?? ""}|${hasPermission("orders:read")}`,
        createElement(RequirePermission, { permission: "orders:read", children: "READ_OK" }),
        createElement(RequirePermission, { permission: "orders:write", fallback: "WRITE_DENIED", children: "WRITE_OK" }),
        createElement(OrganizationSwitcher, { onSwitch: () => undefined })
      );
    }

    const html = renderToStaticMarkup(
      createElement(KlavoProvider, {
        client,
        children: createElement(Probe),
      })
    );
    expect(html).toContain("dev@klavo.io|acme-corp|acme-corp|true");
    expect(html).toContain("READ_OK");
    expect(html).toContain("WRITE_DENIED");
    expect(html).not.toContain("WRITE_OK");
    client.close();
  });

  it("handles catch-all GET/POST [...klavo] route handlers with AEAD PKCE nonce, CSRF, open-redirect blocking, and segment middleware", async () => {
    const secret = "nextjs-web-session-secret-at-least-32-chars!!";
    let lastNonce = "";
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const bodyStr = String(init?.body ?? "");
      const org = bodyStr.includes("organization=globex-labs") ? "globex-labs" : "acme-corp";
      const perms = org === "globex-labs" ? ["orders:read"] : ["orders:read", "orders:write"];
      const mkJwt = (claims: Record<string, unknown>) =>
        `e30.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;
      if (bodyStr.includes("grant_type=refresh_token")) {
        // Omit id_token & refresh_token to verify claim/token preservation on refresh/switchOrg
        return new Response(
          JSON.stringify({
            access_token: mkJwt({ sub: "u-next", org_slug: org, org_roles: ["member"], org_permissions: perms, scope: "openid organizations" }),
            expires_in: 900,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          access_token: mkJwt({ sub: "u-next", org_slug: org, org_roles: ["member"], org_permissions: perms, scope: "openid organizations" }),
          id_token: mkJwt({ sub: "u-next", email: "next@klavo.io", name: "Next User", nonce: lastNonce }),
          refresh_token: `rt-${org}`,
          expires_in: 900,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    try {
      const handlers = createKlavoRouteHandlers({
        issuer: ISSUER,
        clientId: "next-web",
        clientSecret: "sec-next",
        appUrl: "http://localhost:3000",
        sessionSecret: secret,
        scopes: "openid profile email organizations offline_access",
      });

      // 1. Safe returnTo preserved in AEAD-sealed PKCE cookie with nonce
      const loginResp = await handlers.GET(new Request("http://localhost:3000/api/auth/login?returnTo=/dashboard"));
      expect(loginResp.status).toBe(302);
      const loginLoc = new URL(loginResp.headers.get("Location")!);
      expect(loginLoc.searchParams.get("redirect_uri")).toBe("http://localhost:3000/api/auth/callback");
      const pkceCookie = loginResp.headers.get("Set-Cookie")!.split(";")[0];
      const state = loginLoc.searchParams.get("state")!;
      lastNonce = loginLoc.searchParams.get("nonce")!;
      expect(lastNonce.length).toBeGreaterThan(10);

      // Tampered PKCE cookie rejected cleanly with 400
      const badPkceCb = await handlers.GET(
        new Request(`http://localhost:3000/api/auth/callback?code=code-1&state=${state}`, {
          headers: { cookie: "klavo_session_pkce=tampered.value" },
        })
      );
      expect(badPkceCb.status).toBe(400);

      // Wrong RFC 9207 iss rejected with 400
      const badIssCb = await handlers.GET(
        new Request(`http://localhost:3000/api/auth/callback?code=code-1&state=${state}&iss=https://evil.test`, {
          headers: { cookie: pkceCookie },
        })
      );
      expect(badIssCb.status).toBe(400);

      // 2. Callback redirects to /dashboard and seals session cookie
      const cbResp = await handlers.GET(
        new Request(`http://localhost:3000/api/auth/callback?code=code-1&state=${state}&iss=${encodeURIComponent(ISSUER)}`, {
          headers: { cookie: pkceCookie },
        })
      );
      expect(cbResp.status).toBe(302);
      expect(cbResp.headers.get("Location")).toBe("/dashboard");
      const sessionCookie = cbResp.headers.getSetCookie().find((c) => c.startsWith("klavo_session.0="))!.split(";")[0];

      const authedReq = new Request("http://localhost:3000/dashboard", { headers: { cookie: sessionCookie } });
      const principal = await getKlavoPrincipal(authedReq, { sessionSecret: secret });
      expect(principal?.orgSlug).toBe("acme-corp");
      await expect(requireKlavoPermission(authedReq, "orders:write", { sessionSecret: secret })).resolves.toMatchObject({ orgSlug: "acme-corp" });

      // Segment-boundary middleware check: /dashboard-public stays open
      const mw = klavoMiddleware({ sessionSecret: secret });
      expect(await mw(new Request("http://localhost:3000/dashboard-public"), ["/dashboard"])).toBeNull();
      expect((await mw(new Request("http://localhost:3000/dashboard/settings"), ["/dashboard"]))?.status).toBe(302);

      // 3. Cross-origin POST /api/auth/switch-org blocked with 403
      const csrfResp = await handlers.POST(
        new Request("http://localhost:3000/api/auth/switch-org", {
          method: "POST",
          headers: { cookie: sessionCookie, Origin: "https://evil.example", "Content-Type": "application/json" },
          body: JSON.stringify({ organization: "globex-labs" }),
        })
      );
      expect(csrfResp.status).toBe(403);

      // 3b. Same-origin POST /api/auth/switch-org rotates to globex-labs and preserves user email & refreshToken
      const switchResp = await handlers.POST(
        new Request("http://localhost:3000/api/auth/switch-org", {
          method: "POST",
          headers: {
            cookie: sessionCookie,
            Origin: "http://localhost:3000",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ organization: "globex-labs" }),
        })
      );
      expect(switchResp.status).toBe(200);
      expect(await switchResp.json()).toMatchObject({ ok: true, org_slug: "globex-labs" });
      const rotatedCookie = switchResp.headers.getSetCookie().find((c) => c.startsWith("klavo_session.0="))!.split(";")[0];
      const switchedReq = new Request("http://localhost:3000/dashboard", { headers: { cookie: rotatedCookie } });
      const switchedPrincipal = await requireKlavoPermission(switchedReq, "orders:read", { sessionSecret: secret });
      expect(switchedPrincipal.orgSlug).toBe("globex-labs");
      expect(switchedPrincipal.user.email).toBe("next@klavo.io");
      expect(switchedPrincipal.refreshToken).toBe("rt-acme-corp");
      await expect(requireKlavoPermission(switchedReq, "orders:write", { sessionSecret: secret })).rejects.toThrow("FORBIDDEN");

      // 4. Open redirect returnTo rejected -> "/"
      const evilLogin = await handlers.GET(new Request("http://localhost:3000/api/auth/login?returnTo=//evil.example"));
      const evilState = new URL(evilLogin.headers.get("Location")!).searchParams.get("state")!;
      lastNonce = new URL(evilLogin.headers.get("Location")!).searchParams.get("nonce")!;
      const evilPkce = evilLogin.headers.get("Set-Cookie")!.split(";")[0];
      const evilCb = await handlers.GET(
        new Request(`http://localhost:3000/api/auth/callback?code=code-2&state=${evilState}`, {
          headers: { cookie: evilPkce },
        })
      );
      expect(evilCb.headers.get("Location")).toBe("/");

      // 5. Unknown catch-all paths -> 404
      expect((await handlers.GET(new Request("http://localhost:3000/api/auth/unknown"))).status).toBe(404);
      expect((await handlers.POST(new Request("http://localhost:3000/api/auth/login", { method: "POST" }))).status).toBe(404);

      // 6. Logout redirects with appUrl post_logout_redirect_uri
      const logoutResp = await handlers.GET(new Request("http://localhost:3000/api/auth/logout", { headers: { cookie: rotatedCookie } }));
      expect(logoutResp.status).toBe(302);
      expect(new URL(logoutResp.headers.get("Location")!).searchParams.get("post_logout_redirect_uri")).toBe("http://localhost:3000");

      // 7. Branded account & org portal URL helpers + /api/auth/account & /api/auth/org open-redirect safety
      const jsClient = new KlavoClient({ issuer: ISSUER, clientId: "web-1", redirectUri: "http://localhost:3000/callback" });
      expect(jsClient.getAccountPortalUrl({ returnTo: "http://localhost:3000/settings" })).toBe(
        `${ISSUER}/flows/account/?client_id=web-1&return_to=http%3A%2F%2Flocalhost%3A3000%2Fsettings`
      );
      expect(jsClient.getOrgPortalUrl({ orgSlug: "acme", returnTo: "http://localhost:3000" })).toBe(
        `${ISSUER}/flows/org/acme/?client_id=web-1&return_to=http%3A%2F%2Flocalhost%3A3000`
      );
      expect(jsClient.getOrgPortalUrl("acme")).toBe(`${ISSUER}/flows/org/acme/?client_id=web-1`);
      expect(buildKlavoAccountPortalUrl({ issuer: ISSUER, clientId: "web-1" }, { returnTo: "http://localhost:3000/sec" })).toContain(
        "client_id=web-1&return_to="
      );
      expect(buildKlavoOrgPortalUrl({ issuer: ISSUER, clientId: "web-1" }, { orgSlug: "acme" })).toBe(
        `${ISSUER}/flows/org/acme/?client_id=web-1`
      );
      expect(() => buildKlavoOrgPortalUrl({ issuer: ISSUER, clientId: "web-1" }, { orgSlug: "../evil" })).toThrow(/Invalid organization/);

      const acctRedirect = await handlers.GET(new Request("http://localhost:3000/api/auth/account?returnTo=/settings"));
      expect(acctRedirect.status).toBe(302);
      expect(acctRedirect.headers.get("Location")).toBe(
        `${ISSUER}/flows/account/?client_id=next-web&return_to=http%3A%2F%2Flocalhost%3A3000%2Fsettings`
      );
      // External returnTo omitted instead of forwarded
      const evilAcctRedirect = await handlers.GET(new Request("http://localhost:3000/api/auth/account?returnTo=https://evil.example/phish"));
      expect(evilAcctRedirect.headers.get("Location")).toBe(`${ISSUER}/flows/account/?client_id=next-web`);

      const orgRedirect = await handlers.GET(new Request("http://localhost:3000/api/auth/org?orgSlug=acme&returnTo=/team"));
      expect(orgRedirect.status).toBe(302);
      expect(orgRedirect.headers.get("Location")).toBe(
        `${ISSUER}/flows/org/acme/?client_id=next-web&return_to=http%3A%2F%2Flocalhost%3A3000%2Fteam`
      );
      const evilOrgRedirect = await handlers.GET(new Request("http://localhost:3000/api/auth/org?orgSlug=acme&returnTo=//evil.example"));
      expect(evilOrgRedirect.headers.get("Location")).toBe(`${ISSUER}/flows/org/acme/?client_id=next-web`);
      const badSlugRedirect = await handlers.GET(new Request("http://localhost:3000/api/auth/org?orgSlug=../admin"));
      expect(badSlugRedirect.status).toBe(400);

      // 8. Fail-closed missing id_token when openid + nonce requested (Next.js returns 400; JS throws)
      const fakeNoIdAccess = `${Buffer.from(JSON.stringify({ alg: "RS256", typ: "at+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ sub: "u-no-id" })).toString("base64url")}.sig`;
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.endsWith("/oidc/token")) {
          return new Response(
            JSON.stringify({ access_token: fakeNoIdAccess, refresh_token: "rt", expires_in: 300 }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return origFetch(input);
      }) as typeof fetch;

      const noIdLogin = await handlers.GET(new Request("http://localhost:3000/api/auth/login"));
      const noIdState = new URL(noIdLogin.headers.get("Location")!).searchParams.get("state")!;
      const noIdPkce = noIdLogin.headers.get("Set-Cookie")!.split(";")[0];
      const noIdCb = await handlers.GET(
        new Request(`http://localhost:3000/api/auth/callback?code=c-noid&state=${noIdState}`, {
          headers: { cookie: noIdPkce },
        })
      );
      expect(noIdCb.status).toBe(400);

      const jsNoId = new KlavoClient({
        issuer: ISSUER,
        clientId: "web-1",
        redirectUri: "http://localhost:3000/callback",
        storage: new MemoryStorage(),
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ access_token: fakeNoIdAccess, expires_in: 300 }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          ),
      });
      const jsAuthUrl = await jsNoId.buildAuthorizeUrl();
      const jsState = new URL(jsAuthUrl).searchParams.get("state")!;
      await expect(
        jsNoId.handleRedirectCallback(
          `http://localhost:3000/callback?code=c-noid&state=${jsState}&iss=${encodeURIComponent(ISSUER)}`
        )
      ).rejects.toThrow(/Missing id_token/i);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

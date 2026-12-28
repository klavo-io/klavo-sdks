import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ChunkedExpoSecureStore,
  InMemoryExpoSecureStore,
  KlavoExpoClient,
  MAX_CHUNK_BYTES,
  type KlavoExpoSession,
} from "@klavo-io/expo";
import { detectFramework, resolveClientTypeForFramework } from "../packages/cli/src/index.js";
import { buildKlavoSkillMarkdown } from "../packages/cli/src/skill.js";

function makeFakeJwt(payload: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "at+jwt" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${h}.${p}.sig`;
}

describe("@klavo-io/expo chunked SecureStore, RFC 9207, mutex & CLI detection", () => {
  const issuer = "https://auth.klavo.test";
  const encoder = new TextEncoder();

  it("chunks 5KB+ sessions <= 1800 UTF-8 bytes, omits raw id_token, cleans stale chunks, and wipes on corruption including corrupt meta", async () => {
    const rawStore = new InMemoryExpoSecureStore(2048);
    const chunked = new ChunkedExpoSecureStore(rawStore, "klavo_test");

    // Build >5KB session with 2KB+ org_permissions
    const perms = Array.from({ length: 160 }, (_, i) => `resource_module_${i}:read_write_execute`);
    const bigSession = {
      accessToken: "a".repeat(2200),
      refreshToken: "r".repeat(256),
      idToken: "should-never-be-persisted-" + "x".repeat(1200),
      expiresAt: Date.now() + 3_600_000,
      orgRoles: ["owner", "auditor"],
      orgPermissions: perms,
      user: { sub: "user-99", email: "mobile@klavo.test" },
    } as KlavoExpoSession & { idToken: string };

    await chunked.save(bigSession);

    // Every persisted chunk must be strictly <= 1800 UTF-8 bytes
    let chunkCount = 0;
    for (const [k, v] of rawStore.data.entries()) {
      expect(encoder.encode(v).byteLength).toBeLessThanOrEqual(MAX_CHUNK_BYTES);
      expect(v).not.toContain("should-never-be-persisted");
      if (k.includes(".chunk.")) chunkCount += 1;
    }
    expect(chunkCount).toBeGreaterThanOrEqual(3);

    const hydrated = await chunked.load();
    expect(hydrated?.accessToken.length).toBe(2200);
    expect(hydrated?.orgPermissions.length).toBe(160);
    expect((hydrated as unknown as Record<string, unknown>)?.idToken).toBeUndefined();

    // Rotate to smaller session -> trailing stale chunks MUST be deleted
    await chunked.save({
      accessToken: "short-tok",
      refreshToken: "short-ref",
      expiresAt: Date.now() + 600_000,
      orgRoles: ["member"],
      orgPermissions: ["orders:read"],
    });
    const keysAfterShrink = [...rawStore.data.keys()].filter((k) => k.includes(".chunk."));
    expect(keysAfterShrink).toEqual(["klavo_test.chunk.0"]);

    // Corrupt chunk JSON -> wipes cleanly and returns null
    rawStore.data.set("klavo_test.chunk.0", "{corrupt");
    expect(await chunked.load()).toBeNull();
    expect(rawStore.data.size).toBe(0);

    // Corrupt .meta JSON -> sweeps all orphaned chunks cleanly
    rawStore.data.set("klavo_test.meta", "{broken-meta");
    rawStore.data.set("klavo_test.chunk.0", "orphan-0");
    rawStore.data.set("klavo_test.chunk.1", "orphan-1");
    expect(await chunked.load()).toBeNull();
    expect(rawStore.data.size).toBe(0);
  });

  it("enforces RFC 9207 iss, state, nonce, orgSlug allowlist & single-flight mutex across refresh and org switch", async () => {
    const rawStore = new InMemoryExpoSecureStore(2048);
    let refreshCalls = 0;
    let maxConcurrent = 0;
    let active = 0;

    const expiredJwt = makeFakeJwt({
      sub: "u-1",
      org_slug: "acme",
      org_roles: ["admin"],
      org_permissions: ["orders:read"],
    });
    const freshJwt = makeFakeJwt({
      sub: "u-1",
      org_slug: "acme",
      org_roles: ["admin"],
      org_permissions: ["orders:read", "orders:write"],
    });

    const fetchMock = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const body = String(init?.body ?? "");
      if (body.includes("grant_type=refresh_token")) {
        refreshCalls += 1;
        active += 1;
        maxConcurrent = Math.max(maxConcurrent, active);
        await new Promise((r) => setTimeout(r, 20));
        active -= 1;
        return new Response(
          JSON.stringify({
            access_token: freshJwt,
            refresh_token: "ref-2",
            expires_in: 3600,
          }),
          { status: 200 }
        );
      }
      void input;
      return new Response(
        JSON.stringify({
          access_token: expiredJwt,
          id_token: makeFakeJwt({ sub: "u-1", nonce: "expected-nonce" }),
          refresh_token: "ref-1",
          expires_in: 1,
        }),
        { status: 200 }
      );
    }) as typeof fetch;

    const client = new KlavoExpoClient({
      issuer,
      clientId: "expo-app",
      redirectUri: `${issuer}/oidc/native-callback/expo-app`,
      secureStore: rawStore,
      fetchImpl: fetchMock,
    });

    // Reject missing/mismatched RFC 9207 iss
    await expect(
      client.handleRedirectCallback({
        callbackUrl: `${issuer}/oidc/native-callback/expo-app?code=abc&state=st1`,
        expectedState: "st1",
        codeVerifier: "ver1",
      })
    ).rejects.toThrow(/iss/i);

    await expect(
      client.handleRedirectCallback({
        callbackUrl: `${issuer}/oidc/native-callback/expo-app?code=abc&state=st1&iss=https://evil.test`,
        expectedState: "st1",
        codeVerifier: "ver1",
      })
    ).rejects.toThrow(/iss/i);

    // Reject mismatched state
    await expect(
      client.handleRedirectCallback({
        callbackUrl: `${issuer}/oidc/native-callback/expo-app?code=abc&state=wrong&iss=${encodeURIComponent(issuer)}`,
        expectedState: "st1",
        codeVerifier: "ver1",
      })
    ).rejects.toThrow(/state/i);

    // Reject mismatched id_token nonce
    await expect(
      client.handleRedirectCallback({
        callbackUrl: `${issuer}/oidc/native-callback/expo-app?code=abc&state=st1&iss=${encodeURIComponent(issuer)}`,
        expectedState: "st1",
        codeVerifier: "ver1",
        expectedNonce: "wrong-nonce",
      })
    ).rejects.toThrow(/nonce/i);

    // Fail closed when id_token is missing while expectedNonce + openid are active
    const missingIdClient = new KlavoExpoClient({
      issuer,
      clientId: "expo-app",
      redirectUri: `${issuer}/oidc/native-callback/expo-app`,
      secureStore: rawStore,
      fetchImpl: async () =>
        new Response(JSON.stringify({ access_token: expiredJwt, expires_in: 300 }), { status: 200 }),
    });
    await expect(
      missingIdClient.handleRedirectCallback({
        callbackUrl: `${issuer}/oidc/native-callback/expo-app?code=abc&state=st1&iss=${encodeURIComponent(issuer)}`,
        expectedState: "st1",
        codeVerifier: "ver1",
        expectedNonce: "expected-nonce",
      })
    ).rejects.toThrow(/Missing id_token/i);

    // Reject unsafe orgSlug traversal
    expect(() => client.getOrgPortalUrl({ orgSlug: "../admin" })).toThrow(/Invalid organization/i);
    await expect(client.switchOrganization("../admin")).rejects.toThrow(/Invalid organization/i);

    // Seed expired session and fire 10 concurrent getAccessToken() calls -> single POST
    await client.storage.save({
      accessToken: expiredJwt,
      refreshToken: "ref-1",
      expiresAt: Date.now() - 5000,
      orgRoles: ["admin"],
      orgPermissions: ["orders:read"],
    });
    await client.hydrate();
    const tokens = await Promise.all(Array.from({ length: 10 }, () => client.getAccessToken()));
    expect(refreshCalls).toBe(1);
    expect(tokens.every((t) => t === freshJwt)).toBe(true);

    // Concurrent refresh + org switch are serialized (maxConcurrent === 1)
    await Promise.all([
      client.getAccessToken({ forceRefresh: true }),
      client.getAccessToken({ organization: "globex" }),
    ]);
    expect(maxConcurrent).toBe(1);
  });

  it("detects Flutter, Expo, Swift & Android projects as public clients in @klavo-io/cli and updates AAIF SKILL.md", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-io-cli-native-"));
    try {
      const fDir = path.join(tmp, "flut");
      fs.mkdirSync(fDir);
      fs.writeFileSync(path.join(fDir, "pubspec.yaml"), "name: acme_mobile\n");
      expect(detectFramework(fDir)).toBe("flutter");
      expect(resolveClientTypeForFramework("flutter")).toBe("public");

      const eDir = path.join(tmp, "expo");
      fs.mkdirSync(eDir);
      fs.writeFileSync(path.join(eDir, "app.json"), JSON.stringify({ expo: { name: "Demo" } }));
      expect(detectFramework(eDir)).toBe("expo");
      expect(resolveClientTypeForFramework("expo")).toBe("public");

      const sDir = path.join(tmp, "swift");
      fs.mkdirSync(sDir);
      fs.writeFileSync(path.join(sDir, "Package.swift"), "// swift-tools-version: 6.0\n");
      expect(detectFramework(sDir)).toBe("swift");
      expect(resolveClientTypeForFramework("swift")).toBe("public");

      const aDir = path.join(tmp, "android");
      fs.mkdirSync(path.join(aDir, "app"), { recursive: true });
      fs.writeFileSync(path.join(aDir, "app", "build.gradle.kts"), 'plugins { id("com.android.application") }\n');
      expect(detectFramework(aDir)).toBe("android");
      expect(resolveClientTypeForFramework("android")).toBe("public");
      expect(resolveClientTypeForFramework("nextjs")).toBe("confidential");

      const skill = buildKlavoSkillMarkdown(issuer);
      expect(skill).toContain("klavo_io");
      expect(skill).toContain("@klavo-io/expo");
      expect(skill).toContain("KlavoSwift");
      expect(skill).toContain("io.klavo:klavo-android");
      expect(skill).toContain('pip install "klavo-io[fastapi]"');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

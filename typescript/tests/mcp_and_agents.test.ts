import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { createKlavoMcpAuth } from "@klavo-io/node/mcp";
import { KlavoAgentClient, KlavoManagementClient, KlavoVerifier, type JwksDocument } from "@klavo-io/node";
import { handleMcpMessage, KLAVO_MCP_TOOLS, KLAVO_MCP_VERSION } from "@klavo-io/mcp";
import { KLAVO_CLI_VERSION } from "@klavo-io/cli";
import { extractActorClaim, pollDeviceToken, startDeviceAuthorization } from "@klavo-io/js";
import {
  ALL_AGENT_TARGETS,
  renderAgentConfig,
  writeAgentConfigs,
} from "../packages/cli/src/agents.js";
import { installKlavoSkills } from "../packages/cli/src/skill.js";

function createTestRsa(kid = "test-kid-ts") {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" }) as Record<string, string>;
  const jwks: JwksDocument = { keys: [{ ...jwk, kty: "RSA", kid, alg: "RS256", use: "sig" }] };
  const signJwt = (payload: Record<string, unknown>, typ = "at+jwt") => {
    const h = Buffer.from(JSON.stringify({ alg: "RS256", typ, kid })).toString("base64url");
    const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const sig = nodeSign("RSA-SHA256", Buffer.from(`${h}.${p}`), privateKey).toString("base64url");
    return `${h}.${p}.${sig}`;
  };
  return { jwks, signJwt };
}

describe("@klavo-io/node/mcp, @klavo-io/mcp, @klavo-io/js & 13-agent CLI", () => {
  const issuer = "https://auth.klavo.test";
  const resource = "https://mcp.acme.test/v1";

  it("verifies RFC 8693 act claim, case-insensitive Bearer, RFC 9728 path metadata, and allowDelegatedAgents", async () => {
    const { jwks, signJwt } = createTestRsa();
    const now = Math.floor(Date.now() / 1000);
    const delegated = signJwt({
      iss: issuer,
      sub: "user-42",
      aud: resource,
      client_id: "acme-app",
      iat: now,
      exp: now + 600,
      scope: "orders:read",
      principal_type: "delegated_agent",
      org_permissions: ["orders:read"],
      act: { sub: "agent:ag-42", agent_slug: "triage-bot", client_id: "acme-app" },
    });

    expect(extractActorClaim(delegated)?.agentSlug).toBe("triage-bot");

    const verifier = new KlavoVerifier({ issuer, audience: resource, staticJwks: jwks });
    const principal = await verifier.verifyAccessToken(delegated);
    expect(principal.isDelegatedAgent).toBe(true);
    expect(principal.actor?.sub).toBe("agent:ag-42");

    const mcpAuth = createKlavoMcpAuth({
      issuer,
      resource,
      scopesSupported: ["orders:read", "orders:write"],
      staticJwks: jwks,
    });
    expect(mcpAuth.metadataUrl).toBe("https://mcp.acme.test/.well-known/oauth-protected-resource/v1");
    const meta = await mcpAuth.metadataResponse().json();
    expect(meta.resource).toBe(resource);
    expect(meta.authorization_servers).toEqual([issuer]);

    // Missing token -> 401 + WWW-Authenticate
    const unauth = await mcpAuth.authenticate(new Request("https://mcp.acme.test/v1/mcp"));
    expect(unauth.response?.status).toBe(401);
    expect(unauth.response?.headers.get("WWW-Authenticate")).toContain("resource_metadata=");

    // Valid delegated token with lowercase bearer scheme -> principal returned
    const ok = await mcpAuth.authenticate(
      new Request("https://mcp.acme.test/v1/mcp", { headers: { Authorization: `bearer ${delegated}` } }),
      { requiredPermissions: ["orders:read"] }
    );
    expect(ok.principal?.actor?.agentSlug).toBe("triage-bot");

    // Missing permission -> 403 + insufficient_scope
    const forbidden = await mcpAuth.authenticate(
      new Request("https://mcp.acme.test/v1/mcp", { headers: { Authorization: `Bearer ${delegated}` } }),
      { requiredPermissions: ["orders:write"] }
    );
    expect(forbidden.response?.status).toBe(403);
    expect(forbidden.response?.headers.get("WWW-Authenticate")).toContain('error="insufficient_scope"');

    // allowDelegatedAgents: false -> 401
    const strictAuth = createKlavoMcpAuth({
      issuer,
      resource,
      allowDelegatedAgents: false,
      staticJwks: jwks,
    });
    const blocked = await strictAuth.authenticate(
      new Request("https://mcp.acme.test/v1/mcp", { headers: { Authorization: `Bearer ${delegated}` } })
    );
    expect(blocked.response?.status).toBe(401);
  });

  it("exchanges tokens via KlavoAgentClient and runs Device Flow honoring slow_down", async () => {
    const calls: string[] = [];
    const fetchMock = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = String(init?.body ?? "");
      calls.push(`${url}?${body}`);
      if (url.endsWith("/oidc/device_authorization")) {
        return new Response(
          JSON.stringify({
            device_code: "dev-123",
            user_code: "ABCD-2345",
            verification_uri: `${issuer}/flows/device/`,
            expires_in: 600,
            interval: 1,
          }),
          { status: 200 }
        );
      }
      if (body.includes("token-exchange")) {
        return new Response(
          JSON.stringify({
            access_token: "delegated.tok",
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
            token_type: "Bearer",
            expires_in: 300,
          }),
          { status: 200 }
        );
      }
      if (calls.filter((c) => c.includes("device_code")).length === 1) {
        return new Response(JSON.stringify({ error: "slow_down" }), { status: 400 });
      }
      return new Response(JSON.stringify({ access_token: "dev.access", token_type: "Bearer" }), { status: 200 });
    }) as typeof fetch;

    const agent = new KlavoAgentClient({
      issuer,
      consoleUrl: "https://console.klavo.test",
      agentSecret: "klavo_agent_deadbeef_secret",
      defaultResource: resource,
      fetchImpl: async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "https://console.klavo.test/api/v1/vault/tokens/") {
          calls.push(`VAULT:${url}`);
          return new Response(JSON.stringify({ provider: "github", access_token: "gho_vault_ok" }), { status: 200 });
        }
        return fetchMock(input, init);
      },
    });
    const ex = await agent.exchangeToken("user.tok", { scopes: ["orders:read"] });
    expect(ex.access_token).toBe("delegated.tok");
    expect(calls[0]).toContain(`${issuer}/oidc/token`);
    const vaultRes = await agent.getToolToken({ subjectToken: "user.tok", provider: "github" });
    expect(vaultRes.access_token).toBe("gho_vault_ok");
    expect(calls).toContain("VAULT:https://console.klavo.test/api/v1/vault/tokens/");

    const slept: number[] = [];
    const dev = await startDeviceAuthorization({ issuer, clientId: "cli-1", fetchImpl: fetchMock });
    const tok = await pollDeviceToken({
      issuer,
      clientId: "cli-1",
      deviceCode: dev.device_code,
      intervalSeconds: dev.interval,
      fetchImpl: fetchMock,
      sleepImpl: async (ms) => {
        slept.push(ms);
      },
    });
    expect(tok.access_token).toBe("dev.access");
    expect(slept[0]).toBe(6000); // 1s + 5s slow_down
  });

  it("handles @klavo-io/mcp JSON-RPC 2.0 initialize, integer schemas, server info, quickstarts & algorithm guard", async () => {
    const mgmt = new KlavoManagementClient({
      issuer,
      apiKey: "klavo_mgmt_12345678_secret",
      fetchImpl: (async () =>
        new Response(JSON.stringify({ agents: [{ slug: "bot-1" }] }), { status: 200 })) as typeof fetch,
    });

    const init = await handleMcpMessage(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2026-07-28" } },
      mgmt,
      issuer
    );
    expect((init?.result as Record<string, unknown>)?.protocolVersion).toBe("2026-07-28");
    const serverInfo = (init?.result as Record<string, unknown>)?.serverInfo as Record<string, unknown>;
    expect(serverInfo?.name).toBe("@klavo-io/mcp");
    expect(serverInfo?.version).toBe("1.0.0");
    expect(KLAVO_MCP_VERSION).toBe("1.0.0");
    expect(KLAVO_CLI_VERSION).toBe("1.0.0");

    const notif = await handleMcpMessage({ jsonrpc: "2.0", method: "notifications/initialized" }, mgmt, issuer);
    expect(notif).toBeNull();

    const list = await handleMcpMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" }, mgmt, issuer);
    expect(((list?.result as Record<string, unknown>)?.tools as unknown[]).length).toBe(KLAVO_MCP_TOOLS.length);
    expect(KLAVO_MCP_TOOLS.length).toBe(31);

    const byName = new Map(KLAVO_MCP_TOOLS.map((t) => [t.name, t.inputSchema.properties as Record<string, { type: string }>]));
    expect(byName.get("klavo_create_key")?.rsa_bits.type).toBe("integer");
    expect(byName.get("klavo_promote_key")?.retire_grace_seconds.type).toBe("integer");
    expect(byName.get("klavo_retire_key")?.grace_seconds.type).toBe("integer");
    expect(byName.get("klavo_rotate_scim_directory_token")?.grace_hours.type).toBe("integer");

    const infoCall = await handleMcpMessage(
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "klavo_get_server_info", arguments: {} } },
      mgmt,
      issuer
    );
    const infoText = ((infoCall?.result as { content: Array<{ text: string }> }).content[0]).text;
    const infoJson = JSON.parse(infoText) as Record<string, unknown>;
    expect(infoJson.cimd_enabled).toBe(true);
    expect(infoJson.dcr_policy).toBe("open_public_pkce");

    const badAlg = await handleMcpMessage(
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "klavo_create_key", arguments: { algorithm: "HS256" } } },
      mgmt,
      issuer
    );
    expect((badAlg?.result as Record<string, unknown>)?.isError).toBe(true);

    for (const fw of ["flutter", "expo", "swift", "android", "python", "node", "mcp"]) {
      const qs = await handleMcpMessage(
        { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "klavo_get_quickstart", arguments: { framework: fw } } },
        mgmt,
        issuer
      );
      expect((qs?.result as Record<string, unknown>)?.isError).toBe(false);
    }
  });

  it("generates secret-free, escaped, non-destructive configs for all 13 coding agents & AAIF SKILL.md", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-io-agents-"));
    const home = path.join(tmp, "home");
    fs.mkdirSync(home, { recursive: true });

    try {
      expect(ALL_AGENT_TARGETS.length).toBe(13);

      // Seed existing configs to verify non-destructive merge & TOML/YAML escaping
      const codexExisting = '[model]\nname = "o3"\n\n[mcp_servers.other]\ncommand = "echo"\n';
      const codexOut = renderAgentConfig({
        agent: "codex",
        issuer: 'https://console.klavo.test/a"b',
        transport: "http",
        scope: "project",
        cwd: tmp,
        homeDir: home,
        existingContent: codexExisting,
      });
      expect(codexOut.content).toContain('[mcp_servers.other]');
      expect(codexOut.content).toContain('[mcp_servers.klavo]');
      expect(codexOut.content).toContain('url = "https://console.klavo.test/a\\"b/mcp"');
      expect(codexOut.content).toContain('bearer_token_env_var = "KLAVO_MGMT_API_KEY"');
      expect(codexOut.content).not.toMatch(/klavo_mgmt_[a-f0-9]{8}_/);

      const gooseExisting = "GOOSE_MODEL: gpt-4o\nextensions:\n  fetch:\n    enabled: true\n";
      const gooseOut = renderAgentConfig({
        agent: "goose",
        issuer,
        transport: "stdio",
        scope: "global",
        cwd: tmp,
        homeDir: home,
        existingContent: gooseExisting,
      });
      expect(gooseOut.content).toContain("GOOSE_MODEL: gpt-4o");
      expect(gooseOut.content).toContain("  fetch:");
      expect(gooseOut.content).toContain("  klavo:");
      expect(gooseOut.content).toContain("@klavo-io/mcp");
      expect(gooseOut.content).toContain("KLAVO_CONSOLE_URL");
      expect(gooseOut.content).not.toMatch(/klavo_mgmt_[a-f0-9]{8}_/);

      // All JSON configs parse cleanly & preserve pre-existing server
      const jsonSeed = JSON.stringify({ mcpServers: { existing: { command: "noop" } }, servers: { existing: { type: "http", url: "https://ex.test" } } });
      for (const agent of ALL_AGENT_TARGETS) {
        if (agent === "codex" || agent === "goose") continue;
        const out = renderAgentConfig({
          agent,
          issuer,
          transport: "stdio",
          scope: "project",
          cwd: tmp,
          homeDir: home,
          existingContent: jsonSeed,
        });
        expect(out.content).toContain("@klavo-io/mcp");
        expect(out.content).not.toMatch(new RegExp("@" + "klavo/"));
        const parsed = JSON.parse(out.content) as Record<string, unknown>;
        expect(out.content).not.toMatch(/klavo_mgmt_[a-f0-9]{8}_/);
        if (agent === "vscode-copilot") {
          expect(Object.keys(parsed.servers as object)).toContain("existing");
          expect(Object.keys(parsed.servers as object)).toContain("klavo");
        } else if (agent === "opencode") {
          const op = (parsed.mcp as Record<string, unknown>).servers as Record<string, unknown>;
          expect(op.klavo).toBeTruthy();
        } else {
          expect(Object.keys(parsed.mcpServers as object)).toContain("existing");
          expect(Object.keys(parsed.mcpServers as object)).toContain("klavo");
        }
      }

      const written = writeAgentConfigs({
        targets: [...ALL_AGENT_TARGETS],
        issuer,
        transport: "http",
        scope: "project",
        cwd: tmp,
        homeDir: home,
      });
      expect(written.length).toBe(ALL_AGENT_TARGETS.length);

      // AAIF SKILL.md + idempotent AGENTS.md / GEMINI.md
      const firstInstall = installKlavoSkills({ cwd: tmp, issuer, agent: "all" });
      expect(firstInstall.length).toBe(5);
      const agentsMdPath = path.join(tmp, "AGENTS.md");
      const firstContent = fs.readFileSync(agentsMdPath, "utf8");
      installKlavoSkills({ cwd: tmp, issuer, agent: "all" });
      const secondContent = fs.readFileSync(agentsMdPath, "utf8");
      expect(secondContent).toBe(firstContent);
      expect(secondContent.match(/<!-- klavo:start -->/g)?.length).toBe(1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

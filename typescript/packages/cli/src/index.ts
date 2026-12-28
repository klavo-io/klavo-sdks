#!/usr/bin/env node
/**
 * @klavo-io/cli — `klavo-io init`, `klavo-io permissions push`, and 13-agent MCP setup.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { KlavoManagementClient } from "@klavo-io/node";
import {
  ALL_AGENT_TARGETS,
  writeAgentConfigs,
  type AgentTarget,
  type ConfigScope,
  type McpTransport,
} from "./agents.js";
import { runDeviceLogin } from "./device_login.js";
import { installKlavoSkills } from "./skill.js";

export const KLAVO_CLI_VERSION = "1.0.0";
export const DEFAULT_AUTH_ISSUER = "https://auth.klavo.io";
export const DEFAULT_CONSOLE_URL = "https://console.klavo.io";

const PUBLIC_CLIENT_FRAMEWORKS = new Set<DetectedFramework>([
  "react-vite",
  "expo",
  "flutter",
  "swift",
  "android",
]);

export type DetectedFramework =
  | "nextjs"
  | "expo"
  | "react-vite"
  | "flutter"
  | "swift"
  | "android"
  | "fastapi"
  | "django"
  | "unknown";

export function detectFramework(cwd: string): DetectedFramework {
  if (fs.existsSync(path.join(cwd, "pubspec.yaml"))) return "flutter";
  if (fs.existsSync(path.join(cwd, "Package.swift"))) return "swift";
  try {
    if (fs.readdirSync(cwd).some((name) => name.endsWith(".xcodeproj"))) return "swift";
  } catch {
    // ignore unreadable directory
  }
  for (const gradleName of ["build.gradle.kts", "build.gradle", path.join("app", "build.gradle.kts"), path.join("app", "build.gradle")]) {
    const gPath = path.join(cwd, gradleName);
    if (fs.existsSync(gPath) && /com\.android\.application/.test(fs.readFileSync(gPath, "utf8"))) {
      return "android";
    }
  }
  const appJsonPath = path.join(cwd, "app.json");
  if (fs.existsSync(appJsonPath)) {
    try {
      const appJson = JSON.parse(fs.readFileSync(appJsonPath, "utf8")) as Record<string, unknown>;
      if (appJson && typeof appJson === "object" && "expo" in appJson) return "expo";
    } catch {
      // ignore malformed app.json
    }
  }
  const pkgPath = path.join(cwd, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      if (deps.expo) return "expo";
      if (deps.next) return "nextjs";
      if (deps.react || deps.vite) return "react-vite";
    } catch {
      // ignore malformed package.json
    }
  }
  const pyPath = path.join(cwd, "pyproject.toml");
  if (fs.existsSync(pyPath)) {
    const text = fs.readFileSync(pyPath, "utf8");
    if (/fastapi/i.test(text)) return "fastapi";
    if (/django/i.test(text)) return "django";
  }
  if (fs.existsSync(path.join(cwd, "manage.py"))) return "django";
  return "unknown";
}

export function resolveClientTypeForFramework(fw: DetectedFramework): "public" | "confidential" {
  return PUBLIC_CLIENT_FRAMEWORKS.has(fw) ? "public" : "confidential";
}

export function defaultRedirectUriForFramework(fw: DetectedFramework, issuer: string, clientId?: string): string {
  const cleanIssuer = issuer.replace(/\/+$/, "");
  if (fw === "nextjs") return "http://localhost:3000/api/auth/callback";
  if (fw === "react-vite") return "http://localhost:5173/callback";
  if (fw === "expo" || fw === "flutter" || fw === "swift" || fw === "android") {
    return `${cleanIssuer}/oidc/native-callback/${clientId ?? "YOUR_CLIENT_ID"}`;
  }
  return "http://localhost:8000/callback";
}

export interface PermissionsManifest {
  clientId?: string;
  permissions: Array<string | { key: string; label?: string; description?: string }>;
}

export function loadPermissionsManifest(filePath: string): PermissionsManifest {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
  if (Array.isArray(raw)) {
    return { permissions: raw };
  }
  if (raw && typeof raw === "object" && Array.isArray((raw as PermissionsManifest).permissions)) {
    return raw as PermissionsManifest;
  }
  throw new Error("Permissions file must be a JSON array or { clientId?, permissions: [...] }.");
}

export async function pushPermissions(options: {
  issuer: string;
  consoleUrl?: string;
  apiKey: string;
  clientId: string;
  filePath: string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>> {
  const manifest = loadPermissionsManifest(options.filePath);
  const mgmt = new KlavoManagementClient({
    issuer: options.issuer,
    consoleUrl: options.consoleUrl,
    apiKey: options.apiKey,
    fetchImpl: options.fetchImpl,
  });
  return mgmt.syncClientPermissions(options.clientId, manifest.permissions);
}

export function buildEnvSnippet(framework: DetectedFramework, issuer: string, clientId: string): string {
  if (framework === "nextjs") {
    return [
      `KLAVO_ISSUER=${issuer}`,
      `KLAVO_CLIENT_ID=${clientId}`,
      `KLAVO_REDIRECT_URI=http://localhost:3000/api/auth/callback`,
      `KLAVO_SESSION_SECRET=<generate-32-byte-random-secret>`,
    ].join("\n");
  }
  if (framework === "react-vite") {
    return [
      `VITE_KLAVO_ISSUER=${issuer}`,
      `VITE_KLAVO_CLIENT_ID=${clientId}`,
      `VITE_KLAVO_REDIRECT_URI=http://localhost:5173/callback`,
    ].join("\n");
  }
  if (framework === "expo" || framework === "flutter" || framework === "swift" || framework === "android") {
    return [
      `KLAVO_ISSUER=${issuer}`,
      `KLAVO_CLIENT_ID=${clientId}`,
      `KLAVO_REDIRECT_URI=${defaultRedirectUriForFramework(framework, issuer, clientId)}`,
    ].join("\n");
  }
  return [
    `KLAVO_ISSUER=${issuer}`,
    `KLAVO_AUDIENCE=https://api.example.com/v1`,
    `KLAVO_CLIENT_ID=${clientId}`,
  ].join("\n");
}

async function runCli(argv: string[]): Promise<void> {
  const [cmd, sub, ...rest] = argv;
  const flag = (name: string) => {
    const idx = argv.indexOf(name);
    return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : undefined;
  };

  const explicitIssuer = flag("--issuer") ?? process.env.KLAVO_ISSUER_URL ?? process.env.KLAVO_ISSUER;
  const authIssuer = (explicitIssuer ?? DEFAULT_AUTH_ISSUER).replace(/\/+$/, "");
  const consoleUrl = (flag("--console-url") ?? process.env.KLAVO_CONSOLE_URL ?? explicitIssuer ?? DEFAULT_CONSOLE_URL).replace(/\/+$/, "");
  const cliApiKey = flag("--api-key");
  if (cliApiKey) {
    process.stderr.write("klavo-io: Warning — passing --api-key on the command line exposes it in process lists; prefer KLAVO_MGMT_API_KEY.\n");
  }
  const apiKey = cliApiKey ?? process.env.KLAVO_MGMT_API_KEY;

  if (cmd === "--version" || cmd === "-v") {
    console.log(KLAVO_CLI_VERSION);
    return;
  }

  if (cmd === "--help" || cmd === "-h" || !cmd) {
    console.log(
      [
        `klavo-io v${KLAVO_CLI_VERSION} — Official Klavo Developer & Agent CLI`,
        "",
        "Usage:",
        "  klavo-io --version",
        "  klavo-io --help",
        "  klavo-io init [--issuer URL] [--console-url URL]",
        "  klavo-io permissions push --file klavo.permissions.json --client-id ID [--console-url URL]",
        `  klavo-io mcp setup --agent <${ALL_AGENT_TARGETS.join("|")}|all> [--transport http|stdio] [--scope project|global] [--console-url URL] [--with-skill]`,
        "  klavo-io skill install [--agent antigravity|kiro|claude-code|gemini-cli|all] [--issuer URL]",
        "  klavo-io login --client-id ID [--issuer URL] [--scope SCOPES] [--resource URI]",
      ].join("\n")
    );
    return;
  }

  if (cmd === "init") {
    const fw = detectFramework(process.cwd());
    let clientId = flag("--client-id") ?? "YOUR_CLIENT_ID";
    if (apiKey) {
      const mgmt = new KlavoManagementClient({ issuer: consoleUrl, consoleUrl, apiKey });
      const clientType = resolveClientTypeForFramework(fw);
      const created = await mgmt.createClient({
        client_name: path.basename(process.cwd()) || "Klavo App",
        client_type: clientType,
        redirect_uris: [defaultRedirectUriForFramework(fw, authIssuer)],
        org_mode: "optional",
      });
      clientId = String((created.client as Record<string, unknown>)?.client_id ?? clientId);
    }
    const snippet = buildEnvSnippet(fw, authIssuer, clientId);
    fs.writeFileSync(path.join(process.cwd(), ".env.example"), snippet + "\n", "utf8");
    console.log(`Detected framework: ${fw}\nWrote .env.example:\n${snippet}`);
    return;
  }

  if (cmd === "permissions" && sub === "push") {
    const file = flag("--file") ?? "klavo.permissions.json";
    if (!apiKey) throw new Error("Set KLAVO_MGMT_API_KEY.");
    const manifest = loadPermissionsManifest(file);
    const clientId = flag("--client-id") ?? manifest.clientId;
    if (!clientId) throw new Error("Pass --client-id or specify clientId in manifest JSON.");
    const res = await pushPermissions({ issuer: consoleUrl, consoleUrl, apiKey, clientId, filePath: file });
    console.log(`Synced ${manifest.permissions.length} permission(s) to client ${clientId}.`, res);
    return;
  }

  if (cmd === "mcp" && sub === "setup") {
    const rawAgent = (flag("--agent") ?? "all").toLowerCase();
    const targets: AgentTarget[] =
      rawAgent === "all"
        ? [...ALL_AGENT_TARGETS]
        : ALL_AGENT_TARGETS.includes(rawAgent as AgentTarget)
          ? [rawAgent as AgentTarget]
          : (() => {
              throw new Error(`Unknown --agent '${rawAgent}'. Choose one of: ${ALL_AGENT_TARGETS.join(", ")}, all`);
            })();
    const transport: McpTransport = (flag("--transport") ?? "http") === "stdio" ? "stdio" : "http";
    const scope: ConfigScope = (flag("--scope") ?? "project") === "global" ? "global" : "project";
    const written = writeAgentConfigs({ targets, issuer: consoleUrl, transport, scope, cwd: process.cwd() });
    console.log(`Configured ${written.length} MCP target(s) (${transport}, ${scope}):`);
    for (const item of written) {
      console.log(`  - ${item.agent}: ${item.filePath}`);
    }
    if (argv.includes("--with-skill")) {
      const skillFiles = installKlavoSkills({ cwd: process.cwd(), issuer: authIssuer, agent: rawAgent });
      console.log(`Installed ${skillFiles.length} skill/context file(s).`);
    }
    console.log("Export KLAVO_MGMT_API_KEY in your environment (no secrets were written to disk).");
    return;
  }

  if (cmd === "skill" && sub === "install") {
    const agent = (flag("--agent") ?? "all").toLowerCase();
    const files = installKlavoSkills({ cwd: process.cwd(), issuer: authIssuer, agent });
    console.log(`Installed ${files.length} AAIF skill/context file(s):\n${files.map((f) => `  - ${f}`).join("\n")}`);
    return;
  }

  if (cmd === "login") {
    const clientId = flag("--client-id") ?? process.env.KLAVO_CLIENT_ID;
    if (!clientId) throw new Error("Pass --client-id or set KLAVO_CLIENT_ID.");
    const tokens = await runDeviceLogin({
      issuer: authIssuer,
      clientId,
      scope: flag("--scope"),
      resource: flag("--resource"),
    });
    console.log(`Authenticated! Token type: ${String(tokens.token_type ?? "Bearer")}, expires_in: ${String(tokens.expires_in ?? "")}s`);
    console.log("Note: Tokens were not persisted to disk. Store them securely in your OS keychain or CI secret manager.");
    return;
  }

  void rest;
  console.log(
    [
      "Usage:",
      "  klavo-io init [--issuer URL] [--console-url URL]",
      "  klavo-io permissions push --file klavo.permissions.json --client-id ID [--console-url URL]",
      `  klavo-io mcp setup --agent <${ALL_AGENT_TARGETS.join("|")}|all> [--transport http|stdio] [--scope project|global] [--console-url URL] [--with-skill]`,
      "  klavo-io skill install [--agent antigravity|kiro|claude-code|gemini-cli|all] [--issuer URL]",
      "  klavo-io login --client-id ID [--issuer URL] [--scope SCOPES] [--resource URI]",
    ].join("\n")
  );
}

function isExecutedDirectly(): boolean {
  if (typeof process === "undefined" || !process.argv[1]) return false;
  try {
    const argvPath = fs.realpathSync(process.argv[1]);
    const selfPath = fs.realpathSync(fileURLToPath(import.meta.url));
    return argvPath === selfPath;
  } catch {
    return /(?:^|[\\/])klavo-io(?:\.js)?$/.test(process.argv[1]);
  }
}

if (isExecutedDirectly()) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}

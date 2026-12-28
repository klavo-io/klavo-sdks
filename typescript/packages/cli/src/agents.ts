/**
 * Non-destructive, secret-free MCP config serializers & mergers for all 13 coding agents.
 * NEVER writes plaintext `klavo_mgmt_*` API keys to disk.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const ALL_AGENT_TARGETS = [
  "antigravity",
  "kiro",
  "claude-code",
  "codex",
  "copilot-cli",
  "vscode-copilot",
  "gemini-cli",
  "opencode",
  "cursor",
  "windsurf",
  "goose",
  "cline",
  "roo",
] as const;

export type AgentTarget = (typeof ALL_AGENT_TARGETS)[number];
export type McpTransport = "http" | "stdio";
export type ConfigScope = "project" | "global";

export interface GeneratedAgentConfig {
  agent: AgentTarget;
  filePath: string;
  format: "json" | "toml" | "yaml";
  content: string;
}

function escapeTomlString(value: string): string {
  return JSON.stringify(value.replace(/[\x00-\x1f\x7f]/g, ""));
}

function escapeYamlDoubleQuoted(value: string): string {
  return JSON.stringify(value.replace(/[\x00-\x1f\x7f]/g, ""));
}

export function resolveAgentConfigPath(
  agent: AgentTarget,
  scope: ConfigScope,
  cwd: string,
  homeDir = os.homedir()
): string {
  switch (agent) {
    case "antigravity":
      return scope === "global"
        ? path.join(homeDir, ".gemini", "config", "mcp_config.json")
        : path.join(cwd, ".agents", "mcp_config.json");
    case "kiro":
      return scope === "global"
        ? path.join(homeDir, ".kiro", "settings", "mcp.json")
        : path.join(cwd, ".kiro", "settings", "mcp.json");
    case "claude-code":
      return path.join(cwd, ".mcp.json");
    case "codex":
      return scope === "global"
        ? path.join(homeDir, ".codex", "config.toml")
        : path.join(cwd, ".codex", "config.toml");
    case "copilot-cli":
      return path.join(cwd, ".github", "mcp.json");
    case "vscode-copilot":
      return path.join(cwd, ".vscode", "mcp.json");
    case "gemini-cli":
      return scope === "global"
        ? path.join(homeDir, ".gemini", "settings.json")
        : path.join(cwd, ".gemini", "settings.json");
    case "opencode":
      return path.join(cwd, "opencode.json");
    case "cursor":
      return path.join(cwd, ".cursor", "mcp.json");
    case "windsurf":
      return path.join(homeDir, ".codeium", "windsurf", "mcp_config.json");
    case "goose":
      return path.join(homeDir, ".config", "goose", "config.yaml");
    case "cline":
      return scope === "global"
        ? path.join(homeDir, ".cline", "cline_mcp_settings.json")
        : path.join(cwd, "cline_mcp_settings.json");
    case "roo":
      return path.join(cwd, ".roo", "mcp.json");
  }
}

function mergeJsonObject(
  existingRaw: string,
  mutate: (doc: Record<string, unknown>) => void
): string {
  let doc: Record<string, unknown> = {};
  if (existingRaw.trim()) {
    const parsed = JSON.parse(existingRaw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Existing JSON config root must be an object.");
    }
    doc = parsed as Record<string, unknown>;
  }
  mutate(doc);
  return JSON.stringify(doc, null, 2) + "\n";
}

function ensureRecord(parent: Record<string, unknown>, key: string): Record<string, unknown> {
  const cur = parent[key];
  if (cur && typeof cur === "object" && !Array.isArray(cur)) {
    return cur as Record<string, unknown>;
  }
  const next: Record<string, unknown> = {};
  parent[key] = next;
  return next;
}

export function mergeCodexToml(existingRaw: string, issuer: string, transport: McpTransport): string {
  const mcpUrl = `${issuer.replace(/\/+$/, "")}/mcp`;
  const blockLines =
    transport === "http"
      ? [
          "[mcp_servers.klavo]",
          `url = ${escapeTomlString(mcpUrl)}`,
          `bearer_token_env_var = "KLAVO_MGMT_API_KEY"`,
        ]
      : [
          "[mcp_servers.klavo]",
          `command = "npx"`,
          `args = ["-y", "@klavo-io/mcp"]`,
          `env_vars = ["KLAVO_CONSOLE_URL", "KLAVO_MGMT_API_KEY"]`,
        ];
  const block = blockLines.join("\n");

  const sectionRe = /^\[mcp_servers\.klavo\]\r?\n(?:(?!\[)[^\r\n]*\r?\n?)*/m;
  if (sectionRe.test(existingRaw)) {
    return existingRaw.replace(sectionRe, block + "\n");
  }
  const sep = existingRaw.trim() ? existingRaw.replace(/\s*$/, "\n\n") : "";
  return `${sep}${block}\n`;
}

export function mergeGooseYaml(existingRaw: string, issuer: string, transport: McpTransport): string {
  const mcpUrl = `${issuer.replace(/\/+$/, "")}/mcp`;
  const entry =
    transport === "http"
      ? [
          "  klavo:",
          "    name: klavo",
          "    type: streamable_http",
          `    uri: ${escapeYamlDoubleQuoted(mcpUrl)}`,
          "    headers:",
          '      Authorization: "Bearer ${KLAVO_MGMT_API_KEY}"',
          "    enabled: true",
          "    timeout: 60",
        ].join("\n")
      : [
          "  klavo:",
          "    name: klavo",
          "    type: stdio",
          "    cmd: npx",
          "    args:",
          "      - -y",
          `      - ${escapeYamlDoubleQuoted("@klavo-io/mcp")}`,
          "    env_keys:",
          "      - KLAVO_CONSOLE_URL",
          "      - KLAVO_MGMT_API_KEY",
          "    enabled: true",
          "    timeout: 60",
        ].join("\n");

  if (!existingRaw.trim()) {
    return `extensions:\n${entry}\n`;
  }
  const lines = existingRaw.replace(/\r\n/g, "\n").split("\n");
  const extIdx = lines.findIndex((l) => /^extensions:\s*$/.test(l));
  if (extIdx === -1) {
    return `${existingRaw.replace(/\s*$/, "\n")}\nextensions:\n${entry}\n`;
  }

  // Remove existing klavo child block if present under extensions:
  const out: string[] = [];
  let inExtensions = false;
  let skipKlavo = false;
  let inserted = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (i === extIdx) {
      inExtensions = true;
      out.push(line);
      out.push(entry);
      inserted = true;
      continue;
    }
    if (inExtensions) {
      if (line && !line.startsWith(" ") && !line.startsWith("\t") && !line.startsWith("#")) {
        inExtensions = false;
        skipKlavo = false;
      } else if (/^  klavo:\s*$/.test(line)) {
        skipKlavo = true;
        continue;
      } else if (skipKlavo && /^  [A-Za-z0-9_-]+:/.test(line)) {
        skipKlavo = false;
      } else if (skipKlavo) {
        continue;
      }
    }
    out.push(line);
  }
  if (!inserted) out.push(`extensions:\n${entry}`);
  return out.join("\n").replace(/\s*$/, "\n");
}

export function renderAgentConfig(options: {
  agent: AgentTarget;
  issuer: string;
  transport: McpTransport;
  scope: ConfigScope;
  cwd: string;
  homeDir?: string;
  existingContent?: string;
}): GeneratedAgentConfig {
  const { agent, transport, scope, cwd, homeDir } = options;
  const issuer = options.issuer.replace(/\/+$/, "");
  const mcpUrl = `${issuer}/mcp`;
  const existing = options.existingContent ?? "";
  const filePath = resolveAgentConfigPath(agent, scope, cwd, homeDir);

  if (agent === "codex") {
    return { agent, filePath, format: "toml", content: mergeCodexToml(existing, issuer, transport) };
  }
  if (agent === "goose") {
    return { agent, filePath, format: "yaml", content: mergeGooseYaml(existing, issuer, transport) };
  }

  const content = mergeJsonObject(existing, (doc) => {
    if (agent === "vscode-copilot") {
      const inputs = Array.isArray(doc.inputs) ? (doc.inputs as Array<Record<string, unknown>>) : [];
      if (!inputs.some((i) => i && i.id === "klavo_mgmt_api_key")) {
        inputs.push({
          type: "promptString",
          id: "klavo_mgmt_api_key",
          description: "Klavo Management API Key (klavo_mgmt_*)",
          password: true,
        });
      }
      doc.inputs = inputs;
      const servers = ensureRecord(doc, "servers");
      servers.klavo =
        transport === "http"
          ? {
              type: "http",
              url: mcpUrl,
              headers: { Authorization: "Bearer ${input:klavo_mgmt_api_key}" },
            }
          : {
              type: "stdio",
              command: "npx",
              args: ["-y", "@klavo-io/mcp"],
              env: {
                KLAVO_CONSOLE_URL: issuer,
                KLAVO_MGMT_API_KEY: "${input:klavo_mgmt_api_key}",
              },
            };
      return;
    }

    if (agent === "opencode") {
      const mcp = ensureRecord(doc, "mcp");
      const servers = ensureRecord(mcp, "servers");
      servers.klavo =
        transport === "http"
          ? {
              type: "remote",
              url: mcpUrl,
              headers: { Authorization: "Bearer {env:KLAVO_MGMT_API_KEY}" },
              enabled: true,
            }
          : {
              type: "local",
              command: ["npx", "-y", "@klavo-io/mcp"],
              environment: {
                KLAVO_CONSOLE_URL: issuer,
                KLAVO_MGMT_API_KEY: "{env:KLAVO_MGMT_API_KEY}",
              },
              enabled: true,
            };
      return;
    }

    if (agent === "copilot-cli") {
      const servers = ensureRecord(doc, "mcpServers");
      servers.klavo =
        transport === "http"
          ? {
              type: "http",
              url: mcpUrl,
              headers: { Authorization: "Bearer ${KLAVO_MGMT_API_KEY}" },
              tools: ["*"],
            }
          : {
              type: "local",
              command: "npx",
              args: ["-y", "@klavo-io/mcp"],
              env: {
                KLAVO_CONSOLE_URL: issuer,
                KLAVO_MGMT_API_KEY: "${KLAVO_MGMT_API_KEY}",
              },
              tools: ["*"],
            };
      return;
    }

    if (agent === "gemini-cli") {
      const servers = ensureRecord(doc, "mcpServers");
      servers.klavo =
        transport === "http"
          ? {
              httpUrl: mcpUrl,
              headers: { Authorization: "Bearer $KLAVO_MGMT_API_KEY" },
            }
          : {
              command: "npx",
              args: ["-y", "@klavo-io/mcp"],
              env: {
                KLAVO_CONSOLE_URL: issuer,
                KLAVO_MGMT_API_KEY: "$KLAVO_MGMT_API_KEY",
              },
            };
      return;
    }

    if (agent === "claude-code") {
      const servers = ensureRecord(doc, "mcpServers");
      servers.klavo =
        transport === "http"
          ? {
              type: "http",
              url: mcpUrl,
              headers: { Authorization: "Bearer ${KLAVO_MGMT_API_KEY}" },
            }
          : {
              type: "stdio",
              command: "npx",
              args: ["-y", "@klavo-io/mcp"],
              env: {
                KLAVO_CONSOLE_URL: issuer,
                KLAVO_MGMT_API_KEY: "${KLAVO_MGMT_API_KEY}",
              },
            };
      return;
    }

    if (agent === "antigravity" || agent === "windsurf") {
      const servers = ensureRecord(doc, "mcpServers");
      servers.klavo =
        transport === "http"
          ? {
              serverUrl: mcpUrl,
              headers: { Authorization: "Bearer ${KLAVO_MGMT_API_KEY}" },
            }
          : {
              command: "npx",
              args: ["-y", "@klavo-io/mcp"],
              env: {
                KLAVO_CONSOLE_URL: issuer,
                KLAVO_MGMT_API_KEY: "${KLAVO_MGMT_API_KEY}",
              },
            };
      return;
    }

    // kiro, cursor, cline, roo
    const servers = ensureRecord(doc, "mcpServers");
    servers.klavo =
      transport === "http"
        ? {
            url: mcpUrl,
            headers: { Authorization: "Bearer ${KLAVO_MGMT_API_KEY}" },
          }
        : {
            command: "npx",
            args: ["-y", "@klavo-io/mcp"],
            env: {
              KLAVO_CONSOLE_URL: issuer,
              KLAVO_MGMT_API_KEY: "${KLAVO_MGMT_API_KEY}",
            },
          };
  });

  return { agent, filePath, format: "json", content };
}

export function writeAgentConfigs(options: {
  targets: AgentTarget[];
  issuer: string;
  transport: McpTransport;
  scope: ConfigScope;
  cwd: string;
  homeDir?: string;
}): GeneratedAgentConfig[] {
  const results: GeneratedAgentConfig[] = [];
  for (const agent of options.targets) {
    const targetPath = resolveAgentConfigPath(agent, options.scope, options.cwd, options.homeDir);
    const existingContent = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, "utf8") : "";
    const generated = renderAgentConfig({
      agent,
      issuer: options.issuer,
      transport: options.transport,
      scope: options.scope,
      cwd: options.cwd,
      homeDir: options.homeDir,
      existingContent,
    });
    fs.mkdirSync(path.dirname(generated.filePath), { recursive: true });
    fs.writeFileSync(generated.filePath, generated.content, "utf8");
    results.push(generated);
  }
  return results;
}

/**
 * AAIF-compliant SKILL.md and idempotent AGENTS.md / GEMINI.md installer.
 */

import fs from "node:fs";
import path from "node:path";

export const KLAVO_MARKER_START = "<!-- klavo:start -->";
export const KLAVO_MARKER_END = "<!-- klavo:end -->";

export function buildKlavoSkillMarkdown(issuer: string): string {
  const cleanIssuer = issuer.replace(/\/+$/, "");
  return `---
name: klavo-auth
description: Integrate Klavo OIDC / OAuth 2.1, stateless RFC 9068 at+jwt verification, multi-role org RBAC, protect_mcp(), and AgentWorkload RFC 8693 delegation.
---

# Klavo Integration Skill

- **Active Issuer:** \`${cleanIssuer}\`
- **Discovery:** \`${cleanIssuer}/.well-known/openid-configuration\`
- **AI Reference:** \`${cleanIssuer}/llms.txt\` and \`${cleanIssuer}/llms-full.txt\`
- **Control-Plane MCP:** \`${cleanIssuer}/mcp\` (Streamable HTTP \`2026-07-28\`, \`Bearer klavo_mgmt_*\`)

## Security Rules
1. Always require JOSE header \`typ == "at+jwt"\`, \`alg\` in \`["RS256", "ES256"]\` strictly matched to the JWKS key type (\`RSA\` ↔ \`RS256\`, \`EC P-256\` ↔ \`ES256\`), matching \`iss\`, and explicit \`aud\`. Never accept \`id_token\` as a Bearer token.
2. Protect MCP servers with \`KlavoMCPAuth\` (\`pip install "klavo-io[fastapi]"\`, \`from klavo.mcp import KlavoMCPAuth\`) or \`createKlavoMcpAuth\` (\`import { createKlavoMcpAuth } from "@klavo-io/node/mcp"\`).
3. Never hardcode \`klavo_mgmt_*\` or \`klavo_agent_*\` secrets in committed files — always reference environment variables.
4. For delegated AI agents, use RFC 8693 single-hop token exchange via \`KlavoAgentClient\` so \`org_permissions\` stays strictly attenuated (\`user ∩ agent\`).
5. For mobile & native apps, use HTTPS Universal/App Links (\`/.well-known/apple-app-site-association\`, \`/.well-known/assetlinks.json\`, \`/oidc/native-callback/<client_id>\`) with official SDKs: \`klavo_io\` (iOS/Android/macOS/Windows/Linux + Device Flow), \`@klavo-io/expo\` (\`<= 1800\`-byte chunked \`SecureStore\`), \`KlavoSwift\` (Swift 6 SPM), and \`io.klavo:klavo-android\` (direct \`AndroidKeyStore\` AES-256-GCM).
`;
}

export function buildAgentsMarkerBlock(issuer: string): string {
  const cleanIssuer = issuer.replace(/\/+$/, "");
  return `${KLAVO_MARKER_START}
## Klavo Auth & MCP Context
- Issuer: \`${cleanIssuer}\`
- Full agent reference: \`${cleanIssuer}/llms-full.txt\`
- Skill file: \`.agents/skills/klavo/SKILL.md\`
- MCP endpoint: \`${cleanIssuer}/mcp\` (use \`KLAVO_MGMT_API_KEY\` env var; never commit secrets)
${KLAVO_MARKER_END}`;
}

export function upsertMarkedBlock(existing: string, block: string): string {
  const startIdx = existing.indexOf(KLAVO_MARKER_START);
  const endIdx = existing.indexOf(KLAVO_MARKER_END);
  if (startIdx >= 0 && endIdx > startIdx) {
    const before = existing.slice(0, startIdx).replace(/\s*$/, "");
    const after = existing.slice(endIdx + KLAVO_MARKER_END.length).replace(/^\s*/, "");
    return [before, block, after].filter(Boolean).join("\n\n") + "\n";
  }
  const trimmed = existing.trim();
  return trimmed ? `${trimmed}\n\n${block}\n` : `${block}\n`;
}

export function installKlavoSkills(options: {
  cwd: string;
  issuer: string;
  agent: string;
}): string[] {
  const written: string[] = [];
  const skillMd = buildKlavoSkillMarkdown(options.issuer);
  const agentKey = options.agent.toLowerCase();

  const skillTargets = [path.join(options.cwd, ".agents", "skills", "klavo", "SKILL.md")];
  if (agentKey === "kiro" || agentKey === "all") {
    skillTargets.push(path.join(options.cwd, ".kiro", "skills", "klavo", "SKILL.md"));
  }
  if (agentKey === "claude-code" || agentKey === "all") {
    skillTargets.push(path.join(options.cwd, ".claude", "skills", "klavo", "SKILL.md"));
  }

  for (const filePath of skillTargets) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, skillMd, "utf8");
    written.push(filePath);
  }

  const block = buildAgentsMarkerBlock(options.issuer);
  const docTargets = [path.join(options.cwd, "AGENTS.md")];
  if (agentKey === "gemini-cli" || agentKey === "all") {
    docTargets.push(path.join(options.cwd, "GEMINI.md"));
  }
  for (const docPath of docTargets) {
    const cur = fs.existsSync(docPath) ? fs.readFileSync(docPath, "utf8") : "";
    fs.writeFileSync(docPath, upsertMarkedBlock(cur, block), "utf8");
    written.push(docPath);
  }

  return written;
}

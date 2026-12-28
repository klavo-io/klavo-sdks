#!/usr/bin/env node
/**
 * klavo-io-mcp — stdio JSON-RPC 2.0 entrypoint.
 * All diagnostics strictly go to stderr so stdout remains pure JSON-RPC lines.
 */

import { KlavoManagementClient } from "@klavo-io/node";
import { KLAVO_MCP_VERSION, handleMcpMessage, type JsonRpcRequest } from "./index.js";

const MAX_LINE_BYTES = 1_048_576; // 1 MiB cap per JSON-RPC message line
const DEFAULT_CONSOLE_URL = "https://console.klavo.io";

const cliArgs = process.argv.slice(2);
if (cliArgs.includes("--version") || cliArgs.includes("-v")) {
  process.stdout.write(`${KLAVO_MCP_VERSION}\n`);
  process.exit(0);
}
if (cliArgs.includes("--help") || cliArgs.includes("-h")) {
  process.stdout.write(
    [
      `klavo-io-mcp v${KLAVO_MCP_VERSION} — stdio MCP 2026-07-28 control-plane server for Klavo`,
      "",
      "Environment:",
      `  KLAVO_CONSOLE_URL   Klavo console/API base URL (default: ${DEFAULT_CONSOLE_URL})`,
      "  KLAVO_ISSUER_URL    Fallback base URL if KLAVO_CONSOLE_URL is unset",
      "  KLAVO_MGMT_API_KEY  Scoped Management API key (klavo_mgmt_*)",
      "",
      "Usage:",
      "  klavo-io-mcp --version",
      "  klavo-io-mcp --help",
      "  klavo-io-mcp        (reads JSON-RPC 2.0 lines on stdin, writes responses to stdout)",
    ].join("\n") + "\n"
  );
  process.exit(0);
}

const baseUrl = (
  process.env.KLAVO_CONSOLE_URL ??
  process.env.KLAVO_ISSUER_URL ??
  process.env.KLAVO_ISSUER ??
  DEFAULT_CONSOLE_URL
).replace(/\/+$/, "");
const apiKey = process.env.KLAVO_MGMT_API_KEY ?? "";

if (!apiKey) {
  process.stderr.write("klavo-io-mcp: Warning — KLAVO_MGMT_API_KEY is not set; authenticated tool calls will fail.\n");
}

const mgmt = new KlavoManagementClient({ issuer: baseUrl, consoleUrl: baseUrl, apiKey });

function processLine(lineBuf: Buffer): void {
  const trimmed = lineBuf.toString("utf8").trim();
  if (!trimmed) return;
  let parsed: JsonRpcRequest;
  try {
    parsed = JSON.parse(trimmed) as JsonRpcRequest;
  } catch (err) {
    const errResp = {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
    };
    process.stdout.write(JSON.stringify(errResp) + "\n");
    return;
  }

  handleMcpMessage(parsed, mgmt, baseUrl)
    .then((resp) => {
      if (resp !== null) {
        process.stdout.write(JSON.stringify(resp) + "\n");
      }
    })
    .catch((err) => {
      process.stderr.write(`klavo-io-mcp error: ${err instanceof Error ? err.message : String(err)}\n`);
    });
}

let pendingChunks: Buffer[] = [];
let pendingBytes = 0;
let droppingOversizedLine = false;

process.stdin.on("data", (chunk: Buffer | string) => {
  const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
  let offset = 0;
  while (offset < buf.length) {
    const nlIdx = buf.indexOf(0x0a, offset);
    if (nlIdx === -1) {
      const rest = buf.subarray(offset);
      if (!droppingOversizedLine) {
        if (pendingBytes + rest.length > MAX_LINE_BYTES) {
          pendingChunks = [];
          pendingBytes = 0;
          droppingOversizedLine = true;
          process.stdout.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: { code: -32600, message: `Invalid Request: JSON-RPC line exceeds ${MAX_LINE_BYTES} bytes.` },
            }) + "\n"
          );
        } else {
          pendingChunks.push(rest);
          pendingBytes += rest.length;
        }
      }
      break;
    }

    const part = buf.subarray(offset, nlIdx);
    offset = nlIdx + 1;
    if (droppingOversizedLine) {
      droppingOversizedLine = false;
      continue;
    }
    if (pendingBytes + part.length > MAX_LINE_BYTES) {
      pendingChunks = [];
      pendingBytes = 0;
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `Invalid Request: JSON-RPC line exceeds ${MAX_LINE_BYTES} bytes.` },
        }) + "\n"
      );
      continue;
    }
    pendingChunks.push(part);
    const fullLine = pendingChunks.length === 1 ? pendingChunks[0] : Buffer.concat(pendingChunks);
    pendingChunks = [];
    pendingBytes = 0;
    processLine(fullLine);
  }
});

process.stdin.on("end", () => {
  if (!droppingOversizedLine && pendingBytes > 0) {
    const fullLine = pendingChunks.length === 1 ? pendingChunks[0] : Buffer.concat(pendingChunks);
    pendingChunks = [];
    pendingBytes = 0;
    processLine(fullLine);
  }
});

#!/usr/bin/env node
/**
 * Isolated outside-repo npm tarball verifier for all 7 @klavo-io/* packages.
 * Usage: node scripts/verify-pack.mjs [--out-dir <dir>] [--expect-version <semver>]
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(__dirname, "..");
const PACKAGES_DIR = path.join(WORKSPACE_ROOT, "packages");
const PACKAGES = ["js", "node", "react", "nextjs", "mcp", "expo", "cli"];
const workspacePkg = JSON.parse(fs.readFileSync(path.join(WORKSPACE_ROOT, "package.json"), "utf8"));

function parseFlag(argv, name) {
  const idx = argv.indexOf(name);
  if (idx >= 0 && idx + 1 < argv.length) {
    return argv[idx + 1];
  }
  return null;
}

const rawArgs = process.argv.slice(2);
const outDirFlag = parseFlag(rawArgs, "--out-dir");
const requestedOutDir = outDirFlag ? path.resolve(process.cwd(), outDirFlag) : null;
const EXPECTED_VERSION = parseFlag(rawArgs, "--expect-version") ?? String(workspacePkg.version);
const ownsPackDir = requestedOutDir === null;
const packDir = requestedOutDir ?? fs.mkdtempSync(path.join(os.tmpdir(), "klavo-io-pack-tars-"));
const smokeDir = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-io-pack-smoke-"));

const EXTRA_REQUIRED = {
  node: ["dist/mcp.js", "dist/mcp.d.ts"],
  mcp: ["dist/cli.js"],
};

const BIN_TARGETS = [
  { pkg: "cli", binName: "klavo-io", rel: path.join("dist", "index.js") },
  { pkg: "mcp", binName: "klavo-io-mcp", rel: path.join("dist", "cli.js") },
];

try {
  fs.mkdirSync(packDir, { recursive: true });

  // Ensure compiled dist/ outputs exist
  const needsBuild = PACKAGES.some((pkg) => !fs.existsSync(path.join(PACKAGES_DIR, pkg, "dist", "index.js")));
  if (needsBuild) {
    execFileSync(process.execPath, [path.join(__dirname, "build.mjs")], {
      cwd: WORKSPACE_ROOT,
      stdio: "inherit",
    });
  }

  const tarballs = new Map();
  for (const pkg of PACKAGES) {
    const pkgDir = path.join(PACKAGES_DIR, pkg);
    const pkgManifest = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    if (pkgManifest.name !== `@klavo-io/${pkg}`) {
      throw new Error(`Expected package name @klavo-io/${pkg}, got ${pkgManifest.name}`);
    }
    if (pkgManifest.version !== EXPECTED_VERSION) {
      throw new Error(`${pkgManifest.name}: version ${pkgManifest.version} !== ${EXPECTED_VERSION}`);
    }

    const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
    const out = execFileSync(npmBin, ["pack", "--json", "--pack-destination", packDir], {
      cwd: pkgDir,
      encoding: "utf8",
    });
    const parsed = JSON.parse(out);
    // npm <= 11 returns an array ([{ filename, files }]), whereas npm 12+ returns an object keyed by package name ({ "@scope/pkg": { filename, files } }).
    const entry = Array.isArray(parsed)
      ? parsed[0]
      : (parsed?.[pkgManifest.name] ?? Object.values(parsed ?? {})[0]);
    const filename = entry?.filename;
    if (!filename) throw new Error(`npm pack returned no filename for @klavo-io/${pkg}`);
    const tgzPath = path.join(packDir, filename);
    if (!fs.existsSync(tgzPath)) throw new Error(`Missing tarball: ${tgzPath}`);

    const files = (entry.files ?? []).map((f) => f.path);
    const required = [
      "dist/index.js",
      "dist/index.d.ts",
      ...(EXTRA_REQUIRED[pkg] ?? []),
      "LICENSE",
      "README.md",
      "package.json",
    ];
    for (const req of required) {
      if (!files.includes(req)) {
        throw new Error(`${filename}: missing required entry '${req}' (got: ${files.join(", ")})`);
      }
    }
    const leaked = files.filter(
      (f) =>
        f.startsWith("src/") ||
        /\.test\./.test(f) ||
        /\.map$/.test(f) ||
        /(?:^|\/)\.env(?:\.|$)/.test(f) ||
        /(?:^|\/)tsconfig.*\.json$/.test(f)
    );
    if (leaked.length > 0) {
      throw new Error(`${filename}: unexpected leaked file(s): ${leaked.join(", ")}`);
    }
    tarballs.set(pkg, tgzPath);
  }

  // Extract outside the repo so Node ESM cannot climb into sdks/typescript/node_modules
  const scopeDir = path.join(smokeDir, "node_modules", "@klavo-io");
  fs.mkdirSync(scopeDir, { recursive: true });
  for (const [pkg, tgzPath] of tarballs.entries()) {
    const dest = path.join(scopeDir, pkg);
    fs.mkdirSync(dest, { recursive: true });
    execFileSync("tar", ["-xzf", tgzPath, "--strip-components=1", "-C", dest], { stdio: "inherit" });
  }

  // Verify executable mode bits on extracted bin scripts
  for (const { pkg, binName, rel } of BIN_TARGETS) {
    const extractedBin = path.join(scopeDir, pkg, rel);
    const mode = fs.statSync(extractedBin).mode;
    if ((mode & 0o111) === 0) {
      throw new Error(`${binName} (${extractedBin}) is missing executable mode bits (mode=${mode.toString(8)})`);
    }
  }

  // Provide peer dependency `react` solely for @klavo-io/react smoke import
  const reactSrc = path.join(WORKSPACE_ROOT, "node_modules", "react");
  if (!fs.existsSync(reactSrc)) {
    throw new Error(`Expected workspace react at ${reactSrc}. Run 'npm ci' first.`);
  }
  fs.symlinkSync(reactSrc, path.join(smokeDir, "node_modules", "react"), "dir");

  // Create real .bin symlinks mimicking npm install
  const binDir = path.join(smokeDir, "node_modules", ".bin");
  fs.mkdirSync(binDir, { recursive: true });
  const klavoBin = path.join(binDir, "klavo-io");
  const mcpBin = path.join(binDir, "klavo-io-mcp");
  fs.symlinkSync(path.join(scopeDir, "cli", "dist", "index.js"), klavoBin);
  fs.symlinkSync(path.join(scopeDir, "mcp", "dist", "cli.js"), mcpBin);

  fs.writeFileSync(path.join(smokeDir, "package.json"), JSON.stringify({ name: "klavo-io-smoke", type: "module" }), "utf8");

  // Import every package + subpath export from outside-repo consumer dir
  const importCheck = [
    'import "@klavo-io/js";',
    'import "@klavo-io/react";',
    'import "@klavo-io/nextjs";',
    'import "@klavo-io/node";',
    'import "@klavo-io/node/mcp";',
    'import { KLAVO_MCP_VERSION } from "@klavo-io/mcp";',
    'import "@klavo-io/expo";',
    'import { KLAVO_CLI_VERSION } from "@klavo-io/cli";',
    `if (KLAVO_MCP_VERSION !== "${EXPECTED_VERSION}") throw new Error("mcp version mismatch: " + KLAVO_MCP_VERSION);`,
    `if (KLAVO_CLI_VERSION !== "${EXPECTED_VERSION}") throw new Error("cli version mismatch: " + KLAVO_CLI_VERSION);`,
    'console.log("ALL_IMPORTS_OK");',
  ].join("\n");
  const importOut = execFileSync(process.execPath, ["--input-type=module", "-e", importCheck], {
    cwd: smokeDir,
    encoding: "utf8",
  }).trim();
  if (importOut !== "ALL_IMPORTS_OK") {
    throw new Error(`Unexpected import smoke output: ${importOut}`);
  }

  // Test real symlinked bin execution (no hanging stdin!)
  const cliVer = execFileSync(process.execPath, [klavoBin, "--version"], { cwd: smokeDir, encoding: "utf8" }).trim();
  if (cliVer !== EXPECTED_VERSION) throw new Error(`klavo-io --version returned '${cliVer}'`);
  const cliHelp = execFileSync(process.execPath, [klavoBin, "--help"], { cwd: smokeDir, encoding: "utf8" });
  if (!cliHelp.includes("klavo-io")) throw new Error("klavo-io --help missing klavo-io label");

  const mcpVer = execFileSync(process.execPath, [mcpBin, "--version"], { cwd: smokeDir, encoding: "utf8" }).trim();
  if (mcpVer !== EXPECTED_VERSION) throw new Error(`klavo-io-mcp --version returned '${mcpVer}'`);
  const mcpHelp = execFileSync(process.execPath, [mcpBin, "--help"], { cwd: smokeDir, encoding: "utf8" });
  if (!mcpHelp.includes("klavo-io-mcp") || !mcpHelp.includes("KLAVO_CONSOLE_URL")) {
    throw new Error("klavo-io-mcp --help missing klavo-io-mcp or KLAVO_CONSOLE_URL");
  }

  const mcpInitOut = execFileSync(process.execPath, [mcpBin], {
    cwd: smokeDir,
    input: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2026-07-28" } }) + "\n",
    encoding: "utf8",
    timeout: 5000,
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
  const mcpInit = JSON.parse(mcpInitOut);
  if (mcpInit?.result?.serverInfo?.version !== EXPECTED_VERSION || mcpInit?.result?.serverInfo?.name !== "@klavo-io/mcp") {
    throw new Error(`Unexpected MCP initialize serverInfo: ${mcpInitOut}`);
  }

  console.log(`PASS: Verified ${PACKAGES.length} @klavo-io/* tarballs (${EXPECTED_VERSION}), all ESM exports, symlinked bins (0o755), and MCP stdio initialize.`);
} finally {
  fs.rmSync(smokeDir, { recursive: true, force: true });
  if (ownsPackDir) {
    fs.rmSync(packDir, { recursive: true, force: true });
  }
}

#!/usr/bin/env node
/**
 * Zero-dependency topological TypeScript ESM + .d.ts builder for @klavo-io/* packages.
 * Uses existing workspace `tsc` only (zero bundler dependencies).
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(__dirname, "..");
const PACKAGES_DIR = path.join(WORKSPACE_ROOT, "packages");
const TSC_BIN = path.join(WORKSPACE_ROOT, "node_modules", ".bin", process.platform === "win32" ? "tsc.cmd" : "tsc");

// Topological build order: foundational packages first.
const BUILD_ORDER = ["js", "node", "react", "nextjs", "mcp", "expo", "cli"];

const BIN_FILES = [
  path.join(PACKAGES_DIR, "cli", "dist", "index.js"),
  path.join(PACKAGES_DIR, "mcp", "dist", "cli.js"),
];

function ensureShebangAndExecutable(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Expected bin file missing: ${filePath}`);
  }
  const content = fs.readFileSync(filePath, "utf8");
  const normalized = content.startsWith("#!/usr/bin/env node")
    ? content
    : `#!/usr/bin/env node\n${content}`;
  fs.writeFileSync(filePath, normalized, "utf8");
  fs.chmodSync(filePath, 0o755);
}

function collectDeclaredTargets(pkgJson) {
  const targets = new Set();
  if (typeof pkgJson.main === "string") targets.add(pkgJson.main);
  if (typeof pkgJson.types === "string") targets.add(pkgJson.types);
  if (pkgJson.bin && typeof pkgJson.bin === "object") {
    for (const v of Object.values(pkgJson.bin)) {
      if (typeof v === "string") targets.add(v);
    }
  }
  if (pkgJson.exports && typeof pkgJson.exports === "object") {
    for (const val of Object.values(pkgJson.exports)) {
      if (typeof val === "string") {
        targets.add(val);
      } else if (val && typeof val === "object") {
        for (const sub of Object.values(val)) {
          if (typeof sub === "string") targets.add(sub);
        }
      }
    }
  }
  return Array.from(targets);
}

function buildPackage(pkgName) {
  const pkgDir = path.join(PACKAGES_DIR, pkgName);
  const distDir = path.join(pkgDir, "dist");
  const tempTsconfig = path.join(pkgDir, ".tsconfig.build.json");

  fs.rmSync(distDir, { recursive: true, force: true });

  const buildConfig = {
    extends: "../../tsconfig.base.json",
    compilerOptions: {
      noEmit: false,
      rootDir: "./src",
      outDir: "./dist",
      declaration: true,
      declarationMap: false,
      sourceMap: false,
      baseUrl: ".",
      paths: {
        "@klavo-io/js": ["../js/dist/index.d.ts"],
        "@klavo-io/node": ["../node/dist/index.d.ts"],
        "@klavo-io/node/mcp": ["../node/dist/mcp.d.ts"],
      },
    },
    include: ["src/**/*.ts", "src/**/*.tsx"],
    exclude: ["src/**/*.test.ts", "src/**/*.test.tsx"],
  };

  fs.writeFileSync(tempTsconfig, JSON.stringify(buildConfig, null, 2) + "\n", "utf8");
  try {
    execFileSync(TSC_BIN, ["-p", tempTsconfig], {
      cwd: WORKSPACE_ROOT,
      stdio: "inherit",
    });
  } finally {
    fs.rmSync(tempTsconfig, { force: true });
  }
}

function verifyPackageOutputs(pkgName) {
  const pkgDir = path.join(PACKAGES_DIR, pkgName);
  const pkgJsonPath = path.join(pkgDir, "package.json");
  const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
  const targets = collectDeclaredTargets(pkgJson);
  for (const rel of targets) {
    const full = path.join(pkgDir, rel);
    if (!fs.existsSync(full) || fs.statSync(full).size === 0) {
      throw new Error(`${pkgJson.name}: missing or empty entrypoint '${rel}' (${full})`);
    }
  }
}

if (!fs.existsSync(TSC_BIN)) {
  throw new Error(`TypeScript compiler not found at ${TSC_BIN}. Run 'npm ci' in sdks/typescript first.`);
}

for (const pkgName of BUILD_ORDER) {
  buildPackage(pkgName);
}

for (const binFile of BIN_FILES) {
  ensureShebangAndExecutable(binFile);
}

for (const pkgName of BUILD_ORDER) {
  verifyPackageOutputs(pkgName);
}

console.log(`Built and verified ${BUILD_ORDER.length} @klavo-io/* packages in dist/.`);

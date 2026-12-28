# Changelog — Klavo TypeScript & JavaScript SDKs

All notable changes to `@klavo-io/js`, `@klavo-io/react`, `@klavo-io/nextjs`, `@klavo-io/node`, `@klavo-io/mcp`, `@klavo-io/expo`, and `@klavo-io/cli` are documented in this file.

## 1.0.0 — 2026-12-27

- **GA v1.0.0 release** across all 7 `@klavo-io/*` packages in lockstep (binaries: `klavo-io`, `klavo-io-mcp`).
- Compiled `ES2022` ESM `dist/*.js` and `dist/*.d.ts` output via zero-dependency topological TypeScript build pipeline (`scripts/build.mjs`).
- Added npm provenance metadata (`author`, `repository`, `bugs`, `keywords`) and fixed documentation links across all package READMEs.
- Hardened `@klavo-io/nextjs` (AEAD-sealed PKCE cookie with `nonce`, RFC 9207 `iss`, `returnTo` open-redirect protection, refresh/switchOrg claim preservation, `>= 32`-char secret floor, segment-aware middleware expiry check, and same-origin POST CSRF enforcement).
- Hardened `@klavo-io/node` (`nbf`, JWKS `use: "sig"` filtering, HTTPS + same-origin discovery checks, TTL rediscovery, `AbortSignal.timeout`, `204`/non-JSON guards, path-segment traversal protection, multi-`v1=` raw-byte webhook HMAC, and case-insensitive `Bearer` in `@klavo-io/node/mcp`).
- Hardened `@klavo-io/expo` (`expo-crypto` PKCE/state/nonce with Web Crypto fallback, single-flight mutex on org switches, `writeQueue`-serialized `load()`, and orphan chunk sweep on corrupt metadata).
- Hardened `@klavo-io/mcp` (`KLAVO_CONSOLE_URL`, `1 MiB` stdin frame cap, algorithm validation, aligned `integer` schemas, `flutter`/`expo`/`swift`/`android` quickstarts) and `@klavo-io/cli` (`public` client detection for SPA/native frameworks, TOML/YAML escaping, 13-agent MCP setup, and managed cloud defaults).
- Added MIT `LICENSE` (`Copyright (c) 2026 Klavo Contributors`), package `README.md` documentation, and isolated tarball smoke verification (`scripts/verify-pack.mjs --expect-version`).

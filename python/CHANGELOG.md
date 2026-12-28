# Changelog — `klavo-io` Python SDK

## 1.0.0 — 2026-12-27

- **GA v1.0.0 release** published on PyPI as **`klavo-io`** (preserving `import klavo`), in lockstep with `@klavo-io/*`, `klavo_io`, `KlavoSwift`, and `io.klavo:klavo-android`.
- Switched packaging metadata to PEP 639 (`license = "MIT"`, `license-files = ["LICENSE"]`, `setuptools>=77`), added `MANIFEST.in`, classifiers, keywords, and repository URLs.
- Hardened `JWKSCache` (split refresh lock so HTTP I/O does not block cache reads) and `AsyncJWKSCache` (`asyncio.Lock` serialization), HTTPS-only issuer/JWKS discovery with `follow_redirects=False`, `use == "enc"` skip, wrapped network/parse errors, and `close()` / `aclose()` context managers.
- Hardened `KlavoManagementClient` and `AsyncKlavoManagementClient` with `_seg()` path-segment validation, optional `console_url`, `204` / non-JSON response guards, and `close()` / `aclose()` context managers.
- Hardened `klavo.mcp` (`www_authenticate_header` CRLF/backslash/Latin-1 sanitization, case-insensitive `Bearer`, empty `HEAD` body, RFC 9728 path-inserted metadata URL), `klavo.webhooks` (ASCII-only timestamp digits, wrapped UTF-8 errors, multi-`v1=` rotation), and `klavo.fastapi` / `klavo.django` (case-insensitive `Bearer`, DRF `BaseAuthentication` subclassing).
- Added PEP 561 `py.typed` marker and MIT `LICENSE` (`Copyright (c) 2026 Klavo Contributors`).

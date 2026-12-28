# Changelog — `klavo_io`

## 1.0.0

- **GA v1.0.0 release** published on pub.dev as **`klavo_io`** (`lib/klavo_io.dart`, `klavoIoVersion = '1.0.0'`) in lockstep with the Klavo SDK suite.
- Added `repository`, `issue_tracker`, `topics`, runnable `example/` app, and MIT `LICENSE` (`Copyright (c) 2026 Klavo Contributors`).
- Hardened `orgRequest` (single leading `/`, issuer-origin lock, HTTPS enforcement, `followRedirects = false`, `15s` timeout, wrapped `FormatException`), `orgSlug` regex validation, terminal-only refresh session clearing, `await launchUrl`, `PlatformException` recovery in `KlavoSecureTokenStorage.load()`, refresh mutex serialization across `switchOrganization`/`signOut`, exact RFC 9207 `iss`, and constant-time `state` comparison.

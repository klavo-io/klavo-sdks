# Changelog — `io.klavo:klavo-android`

## 1.0.0

- **GA v1.0.0 release** in lockstep with the Klavo SDK suite (`KLAVO_ANDROID_VERSION = "1.0.0"`).
- Added `klavo/consumer-rules.pro`, Gradle `8.11.1` wrapper (`gradlew`, `gradlew.bat`, `gradle/wrapper/*`), `withJavadocJar()`, Maven Central POM `<developers>` + `<scm>`, conditional in-memory PGP `signing`, aligned `compileSdk = 35` (removing `android.suppressUnsupportedCompileSdk`), and MIT `LICENSE` (`Copyright (c) 2026 Klavo Contributors`).
- Replaced `java.util.Base64` with pure-Kotlin RFC 4648 base64url helpers (`minSdk 24` safe).
- Hardened `KlavoClient` (`CancellationException` rethrow, terminal-only session wipe, HTTPS issuer enforcement, `instanceFollowRedirects = false`, `conn.disconnect()`, origin-locked `/`-prefixed `orgRequest`, exact RFC 9207 `iss`, constant-time `state`, wrapped `JSONException`), redacted `KlavoSession.toString()`, and hardened `KeystoreTokenStore` (`Dispatchers.IO`, `Mutex`, version-byte GCM AAD, crypto-only wipe, `.tmp` backup exclusion XML).

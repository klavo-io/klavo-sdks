# `klavo-android` (`io.klavo:klavo-android`)

Modern zero-deprecation Kotlin Coroutines SDK for **Android (`minSdk = 24`, `compileSdk = 35`)**.

- Direct **`AndroidKeyStore` 256-bit `AES/GCM/NoPadding`** in `context.noBackupFilesDir` with version-byte GCM AAD, `Dispatchers.IO`, and `Mutex` serialization (zero dependency on deprecated `androidx.security:security-crypto`)
- Backup exclusions in `res/xml/klavo_backup_rules.xml` & `klavo_data_extraction_rules.xml` (including `.tmp`)
- Pure-Kotlin RFC 4648 base64url encoder/decoder (`minSdk 24` safe)
- Graceful wipe strictly on crypto/parse corruption (never transient I/O errors)
- `kotlinx.coroutines.sync.Mutex` single-flight refresh (`CancellationException`-safe, terminal-only session wipe)
- Redacted `KlavoSession.toString()` preventing accidental token logging
- Chrome Custom Tabs PKCE `S256` + exact RFC 9207 `iss` & constant-time `state` callback verification
- `consumer-rules.pro` R8/ProGuard rules, Javadoc + Sources JARs, and Gradle `8.11.1` wrapper (`./gradlew`)

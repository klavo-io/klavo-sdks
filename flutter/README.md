# `klavo_io`

Official Klavo OIDC / OAuth 2.1 SDK for **Flutter** (**iOS, Android, macOS, Windows, Linux & POS kiosks** — production-ready Flutter OIDC + PKCE SDK for Klavo Cloud).

- Modern `flutter_secure_storage: ^11.2.0` (`AndroidOptions(storageNamespace: ...)`, zero removed v10 flags)
- `flutter_web_auth_2: ^6.1.0` for OS system auth sessions + built-in pure-Dart **RFC 8252 loopback listener** (`127.0.0.1:<port>/callback`) for Windows/Linux desktop apps
- Exact RFC 9207 `iss` + constant-time `state` validation & single-flight refresh mutex
- RFC 8628 Device Flow for headless/kiosk POS displays
- Zero-redirect `switchOrganization()` & origin-locked `/oidc/org/*` self-service RBAC client

```dart
import 'package:klavo_io/klavo_io.dart';

final klavo = KlavoClient(
  issuer: 'https://auth.klavo.io',
  clientId: 'acme-mobile',
  redirectUri: 'https://auth.klavo.io/oidc/native-callback/acme-mobile',
);
```

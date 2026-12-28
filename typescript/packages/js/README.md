# @klavo-io/js

Official browser and runtime-agnostic OAuth 2.1 / OIDC (`S256` PKCE) client for [Klavo](https://klavo.io), with zero-redirect organization switching and cross-tab single-flight refresh locking.

## Install

```bash
npm install @klavo-io/js
```

## Quickstart

```ts
import { KlavoClient } from "@klavo-io/js";

const klavo = new KlavoClient({
  issuer: "https://auth.klavo.io",
  clientId: "your-client-id",
  redirectUri: "https://app.example.com/callback",
});
```

Docs: <https://docs.klavo.io/sdks/typescript-web-and-nextjs>

## License

MIT

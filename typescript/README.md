# Klavo TypeScript & JavaScript SDKs

Official `v1.0.0` TypeScript/JavaScript monorepo for [Klavo](https://klavo.io) — Managed Cloud Identity, RBAC & Agentic Auth.

## Packages

| Package | Description |
| :--- | :--- |
| [`@klavo-io/js`](./packages/js/README.md) | Browser & runtime-agnostic OAuth 2.1 / PKCE (`S256`) + org-switching client |
| [`@klavo-io/react`](./packages/react/README.md) | Flat `<KlavoProvider>` and `useKlavo()` hook for React 18/19 SPAs |
| [`@klavo-io/nextjs`](./packages/nextjs/README.md) | Encrypted chunked cookie sessions and App Router handlers for Next.js |
| [`@klavo-io/node`](./packages/node/README.md) | Node.js `at+jwt` verifier (`RS256`/`ES256`), M2M, Management v1, Agent RFC 8693, webhooks & `@klavo-io/node/mcp` |
| [`@klavo-io/mcp`](./packages/mcp/README.md) | `klavo-io-mcp` stdio MCP control-plane server (31 tools) |
| [`@klavo-io/expo`](./packages/expo/README.md) | React Native / Expo OAuth 2.1 PKCE with chunked `SecureStore` persistence |
| [`@klavo-io/cli`](./packages/cli/README.md) | `klavo-io` developer CLI for device login, SDK init, and 13-agent MCP wiring |

## Development

```bash
npm ci
npm run build
npm run typecheck
npm test
npm run pack:verify
```

Full documentation: <https://docs.klavo.io>

## License

MIT — see [LICENSE](./LICENSE).

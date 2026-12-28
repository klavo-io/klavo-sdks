# @klavo-io/node

Official Node.js (>= 20) SDK for [Klavo](https://klavo.io):

- Strict `at+jwt` verifier (`RS256` & `ES256`, RFC 9068)
- Machine-to-Machine (`client_credentials`) client
- Headless Management API v1 client (`klavo_mgmt_*`)
- Delegated Agent RFC 8693 token exchange client (`klavo_agent_*`)
- `X-Klavo-Signature` webhook verification (multi-`v1` rotation)
- `@klavo-io/node/mcp` helper for MCP servers

## Install

```bash
npm install @klavo-io/node
```

Docs: <https://docs.klavo.io/sdks/typescript-web-and-nextjs> and <https://docs.klavo.io/agents/mcp-and-delegated-agents>

## License

MIT

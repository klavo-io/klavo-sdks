/**
 * @klavo-io/mcp — Stateless JSON-RPC 2.0 MCP control-plane server for stdio transport.
 *
 * Negotiates MCP 2026-07-28 (with fallback for 2025-11-25 and 2025-03-26).
 * Strictly keeps diagnostics off stdout!
 */

import { KlavoManagementClient } from "@klavo-io/node";

export const KLAVO_MCP_VERSION = "1.0.0";
export const SUPPORTED_PROTOCOL_VERSIONS = ["2026-07-28", "2025-11-25", "2025-03-26"] as const;

export const KLAVO_MCP_TOOLS = [
  {
    name: "klavo_get_server_info",
    description: "Return active Klavo issuer URL, OAuth 2.1 endpoints, and MCP capabilities.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_list_clients",
    description: "List OIDC client applications visible to this API key.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_client",
    description: "Create an OIDC client application (defaults to stateless at+jwt).",
    inputSchema: {
      type: "object",
      properties: {
        client_name: { type: "string" },
        redirect_uris: { type: "array", items: { type: "string" } },
        client_type: { type: "string", enum: ["confidential", "public"] },
        org_mode: { type: "string", enum: ["disabled", "optional", "required"] },
        native_app_config: { type: "object" },
      },
      required: ["client_name", "redirect_uris"],
    },
  },
  {
    name: "klavo_sync_client_permissions",
    description: "Replace declarative defined_permissions catalog on a client application.",
    inputSchema: {
      type: "object",
      properties: {
        client_id: { type: "string" },
        permissions: { type: "array" },
      },
      required: ["client_id", "permissions"],
    },
  },
  {
    name: "klavo_list_resources",
    description: "List registered RFC 8707 API resources / MCP audiences.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_resource",
    description: "Register a new RFC 8707 API resource (audience).",
    inputSchema: {
      type: "object",
      properties: {
        identifier: { type: "string" },
        name: { type: "string" },
        scopes: { type: "array", items: { type: "string" } },
        allow_dynamic_clients: { type: "boolean" },
      },
      required: ["identifier", "name"],
    },
  },
  {
    name: "klavo_list_organizations",
    description: "List B2B organizations (global keys only).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_organization",
    description: "Create a B2B organization (global keys only).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        slug: { type: "string" },
        require_mfa: { type: "boolean" },
      },
      required: ["name", "slug"],
    },
  },
  {
    name: "klavo_list_roles",
    description: "List roles (system + custom) for an organization.",
    inputSchema: {
      type: "object",
      properties: { org_id: { type: "string" } },
      required: ["org_id"],
    },
  },
  {
    name: "klavo_list_agents",
    description: "List registered AgentWorkload principals.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_agent",
    description: "Create an AgentWorkload (returns one-time klavo_agent_* secret).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        slug: { type: "string" },
        client_id: { type: "string" },
        allowed_scopes: { type: "array", items: { type: "string" } },
        allowed_permissions: { type: "array", items: { type: "string" } },
        allowed_resource_ids: { type: "array", items: { type: "string" } },
      },
      required: ["name", "slug", "client_id"],
    },
  },
  {
    name: "klavo_get_quickstart",
    description: "Return integration quickstart code for nextjs, react, python, node, flutter, expo, swift, android, or mcp.",
    inputSchema: {
      type: "object",
      properties: { framework: { type: "string" } },
    },
  },
  {
    name: "klavo_list_keys",
    description: "List OIDC/JWT signing keys and JWKS rotation status (global keys:read only).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_key",
    description: "Generate a pre-published 'next' RS256 (default) or ES256 signing key (global keys:write only).",
    inputSchema: {
      type: "object",
      properties: {
        algorithm: { type: "string", enum: ["RS256", "ES256"] },
        kid: { type: "string" },
        rsa_bits: { type: "integer", enum: [2048, 3072, 4096] },
      },
    },
  },
  {
    name: "klavo_promote_key",
    description: "Atomically promote a 'next' or 'retired' signing key to 'active' (global keys:write only).",
    inputSchema: {
      type: "object",
      properties: {
        kid: { type: "string" },
        retire_grace_seconds: { type: "integer" },
      },
      required: ["kid"],
    },
  },
  {
    name: "klavo_retire_key",
    description: "Retire a non-active signing key with optional grace window (global keys:write only).",
    inputSchema: {
      type: "object",
      properties: {
        kid: { type: "string" },
        grace_seconds: { type: "integer" },
      },
      required: ["kid"],
    },
  },
  {
    name: "klavo_revoke_key",
    description: "Emergency kill-switch for a non-active signing key (global keys:write only).",
    inputSchema: {
      type: "object",
      properties: { kid: { type: "string" } },
      required: ["kid"],
    },
  },
  {
    name: "klavo_list_tool_providers",
    description: "List Outbound Tool Token Vault OAuth providers (vault:read).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_tool_provider",
    description: "Register an Outbound Tool Token Vault OAuth provider (vault:write).",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string" },
        display_name: { type: "string" },
        provider_preset: { type: "string", enum: ["github", "google", "slack", "linear", "notion", "custom"] },
        authorize_url: { type: "string" },
        token_url: { type: "string" },
        userinfo_url: { type: "string" },
        oauth_client_id: { type: "string" },
        oauth_client_secret: { type: "string" },
        default_scopes: { type: "array", items: { type: "string" } },
        client_id: { type: "string" },
      },
      required: ["oauth_client_id"],
    },
  },
  {
    name: "klavo_add_organization_domain",
    description: "Register a pending tenant domain for DNS TXT verification (orgs:write).",
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { type: "string" },
        domain: { type: "string" },
      },
      required: ["organization_id", "domain"],
    },
  },
  {
    name: "klavo_verify_organization_domain",
    description: "Verify a pending tenant domain via _klavo-challenge DNS TXT lookup (orgs:write).",
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { type: "string" },
        domain_id: { type: "string" },
      },
      required: ["organization_id", "domain_id"],
    },
  },
  {
    name: "klavo_create_sso_connection",
    description: "Create an enterprise SAML 2.0 or external OIDC SSO connection for an organization (orgs:write).",
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { type: "string" },
        slug: { type: "string" },
        display_name: { type: "string" },
        protocol: { type: "string", enum: ["saml", "oidc"] },
        is_enabled: { type: "boolean" },
        is_default_for_org: { type: "boolean" },
        trust_idp_mfa: { type: "boolean" },
        saml_idp_entity_id: { type: "string" },
        saml_idp_sso_url: { type: "string" },
        saml_idp_x509_cert: { type: "string" },
        oidc_issuer_url: { type: "string" },
        oidc_client_id: { type: "string" },
        oidc_client_secret: { type: "string" },
      },
      required: ["organization_id", "slug", "protocol"],
    },
  },
  {
    name: "klavo_list_scim_directories",
    description: "List SCIM 2.0 directory connectors for an organization (orgs:read).",
    inputSchema: {
      type: "object",
      properties: { organization_id: { type: "string" } },
      required: ["organization_id"],
    },
  },
  {
    name: "klavo_create_scim_directory",
    description: "Create a SCIM 2.0 directory connector and return its one-time klavo_scim_* token (orgs:write).",
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { type: "string" },
        name: { type: "string" },
        slug: { type: "string" },
        provider_vendor: { type: "string", enum: ["okta", "entra_id", "google_workspace", "onelogin", "ping", "jumpcloud", "custom"] },
        override_sso_group_sync: { type: "boolean" },
        deprovision_mode: { type: "string", enum: ["suspend", "remove_membership"] },
        group_role_mappings: { type: "object" },
      },
      required: ["organization_id", "name", "slug"],
    },
  },
  {
    name: "klavo_rotate_scim_directory_token",
    description: "Rotate a SCIM 2.0 directory bearer token with a 0..168h grace window (orgs:write).",
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { type: "string" },
        directory_id: { type: "string" },
        grace_hours: { type: "integer" },
      },
      required: ["organization_id", "directory_id"],
    },
  },
  {
    name: "klavo_verify_audit_chain",
    description: "Verify tamper-evident AuditLog HMAC-SHA256 hash chain continuity and head anchor (audit:read).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_create_siem_stream",
    description: "Create a cursor-driven SIEM stream sink (splunk_hec, datadog, elastic_bulk, webhook_ndjson) (siem:write).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        provider_type: { type: "string", enum: ["splunk_hec", "datadog", "elastic_bulk", "webhook_ndjson"] },
        endpoint_url: { type: "string" },
        auth_token: { type: "string" },
        source_label: { type: "string" },
        action_filter_prefixes: { type: "array", items: { type: "string" } },
        batch_size: { type: "integer" },
      },
      required: ["name", "provider_type", "endpoint_url"],
    },
  },
  {
    name: "klavo_export_user_gdpr_data",
    description: "Build a secret-stripped, SHA-256-manifested GDPR Art. 15/20 JSON export for a user (users:read).",
    inputSchema: {
      type: "object",
      properties: { user_id: { type: "string" } },
      required: ["user_id"],
    },
  },
  {
    name: "klavo_get_license_status",
    description: "Return active Klavo Cloud subscription plan tier, feature entitlements, and quota usage (global license:read | billing:read | audit:read).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "klavo_activate_license_key",
    description: "Verify and activate a signed Klavo Enterprise entitlement key (global license:write).",
    inputSchema: {
      type: "object",
      properties: { license_key: { type: "string" } },
      required: ["license_key"],
    },
  },
  {
    name: "klavo_get_usage_metering_report",
    description: "Return signed UTC-monthly MAU/MAO & volume metering attestation report (global billing:read | audit:read).",
    inputSchema: {
      type: "object",
      properties: { period: { type: "string", description: "Optional YYYY-MM UTC month." } },
    },
  },
] as const;

export interface JsonRpcRequest {
  jsonrpc: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

async function callTool(
  mgmt: KlavoManagementClient,
  issuer: string,
  name: string,
  args: Record<string, unknown>
): Promise<unknown> {
  const cleanIssuer = issuer.replace(/\/+$/, "");
  switch (name) {
    case "klavo_get_server_info":
      return {
        name: "Klavo",
        issuer: cleanIssuer,
        mcp_endpoint: `${cleanIssuer}/mcp`,
        discovery: `${cleanIssuer}/.well-known/openid-configuration`,
        llms_txt: `${cleanIssuer}/llms.txt`,
        cimd_enabled: process.env.KLAVO_CIMD_ENABLED !== "false",
        dcr_policy: process.env.KLAVO_DCR_POLICY ?? "open_public_pkce",
        protocol_versions: [...SUPPORTED_PROTOCOL_VERSIONS],
      };
    case "klavo_list_clients":
      return mgmt.listClients();
    case "klavo_create_client":
      return mgmt.createClient(args);
    case "klavo_sync_client_permissions":
      return mgmt.syncClientPermissions(
        String(args.client_id ?? ""),
        Array.isArray(args.permissions) ? args.permissions : []
      );
    case "klavo_list_resources":
      return mgmt.request("GET", "/api/v1/resources/");
    case "klavo_create_resource":
      return mgmt.request("POST", "/api/v1/resources/", args);
    case "klavo_list_organizations":
      return mgmt.request("GET", "/api/v1/organizations/");
    case "klavo_create_organization":
      return mgmt.request("POST", "/api/v1/organizations/", args);
    case "klavo_list_roles":
      return mgmt.request("GET", `/api/v1/organizations/${encodeURIComponent(String(args.org_id ?? ""))}/roles/`);
    case "klavo_list_agents":
      return mgmt.listAgents();
    case "klavo_create_agent":
      return mgmt.createAgent(args);
    case "klavo_list_keys":
      return mgmt.listKeys();
    case "klavo_create_key": {
      const alg = args.algorithm === undefined ? "RS256" : String(args.algorithm);
      if (alg !== "RS256" && alg !== "ES256") {
        throw new Error(`Unsupported signing key algorithm '${alg}'; expected RS256 or ES256.`);
      }
      return mgmt.createKey({
        algorithm: alg,
        kid: typeof args.kid === "string" ? args.kid : undefined,
        rsa_bits: typeof args.rsa_bits === "number" ? args.rsa_bits : undefined,
      });
    }
    case "klavo_promote_key":
      return mgmt.promoteKey(
        String(args.kid ?? ""),
        typeof args.retire_grace_seconds === "number" ? args.retire_grace_seconds : 172800
      );
    case "klavo_retire_key":
      return mgmt.retireKey(
        String(args.kid ?? ""),
        typeof args.grace_seconds === "number" ? args.grace_seconds : 172800
      );
    case "klavo_revoke_key":
      return mgmt.revokeKey(String(args.kid ?? ""));
    case "klavo_list_tool_providers":
      return mgmt.listToolProviders();
    case "klavo_create_tool_provider":
      return mgmt.createToolProvider(args);
    case "klavo_add_organization_domain":
      return mgmt.addOrganizationDomain(String(args.organization_id ?? ""), String(args.domain ?? ""));
    case "klavo_verify_organization_domain":
      return mgmt.verifyOrganizationDomain(String(args.organization_id ?? ""), String(args.domain_id ?? ""));
    case "klavo_create_sso_connection":
      return mgmt.createSsoConnection(String(args.organization_id ?? ""), args);
    case "klavo_list_scim_directories":
      return mgmt.listScimDirectories(String(args.organization_id ?? ""));
    case "klavo_create_scim_directory":
      return mgmt.createScimDirectory(String(args.organization_id ?? ""), args);
    case "klavo_rotate_scim_directory_token":
      return mgmt.rotateScimDirectoryToken(
        String(args.organization_id ?? ""),
        String(args.directory_id ?? ""),
        typeof args.grace_hours === "number" ? args.grace_hours : 24
      );
    case "klavo_verify_audit_chain":
      return mgmt.verifyAuditChain();
    case "klavo_create_siem_stream":
      return mgmt.createSiemStream(args);
    case "klavo_export_user_gdpr_data":
      return mgmt.exportUserGdprData(String(args.user_id ?? ""));
    case "klavo_get_license_status":
      return mgmt.getLicense();
    case "klavo_activate_license_key":
      return mgmt.activateLicense(String(args.license_key ?? ""));
    case "klavo_get_usage_metering_report":
      return mgmt.getBillingUsage(args.period ? String(args.period) : undefined);
    case "klavo_get_quickstart": {
      const fw = String(args.framework ?? "mcp").toLowerCase();
      const map: Record<string, string> = {
        mcp: `npx @klavo-io/cli mcp setup --agent all --transport http --issuer ${cleanIssuer} --with-skill`,
        python: `pip install "klavo-io[fastapi]"\nfrom klavo.mcp import KlavoMCPAuth\nmcp_auth = KlavoMCPAuth(issuer="${cleanIssuer}", resource="https://mcp.example.com")`,
        fastapi: `pip install "klavo-io[fastapi]"\nfrom klavo.fastapi import KlavoAuth\nauth = KlavoAuth(issuer="${cleanIssuer}", audience="https://api.example.com")`,
        django: `pip install "klavo-io[django]"\n# settings.py: REST_FRAMEWORK = {"DEFAULT_AUTHENTICATION_CLASSES": ["klavo.django.KlavoJWTAuthentication"]}`,
        node: `import { createKlavoMcpAuth } from "@klavo-io/node/mcp";\nconst mcpAuth = createKlavoMcpAuth({ issuer: "${cleanIssuer}", resource: "https://mcp.example.com" });`,
        nextjs: `import { createKlavoRouteHandlers } from "@klavo-io/nextjs"; // issuer: ${cleanIssuer}`,
        react: `import { KlavoProvider } from "@klavo-io/react"; // issuer: ${cleanIssuer}`,
        flutter: `// pubspec.yaml: klavo_io: ^1.0.0\nimport 'package:klavo_io/klavo_io.dart';\nfinal client = KlavoClient(issuer: '${cleanIssuer}', clientId: 'YOUR_CLIENT_ID', redirectUri: '${cleanIssuer}/oidc/native-callback/YOUR_CLIENT_ID');`,
        expo: `// npm install @klavo-io/expo\nimport { KlavoExpoClient } from "@klavo-io/expo";\nconst client = new KlavoExpoClient({ issuer: "${cleanIssuer}", clientId: "YOUR_CLIENT_ID", redirectUri: "${cleanIssuer}/oidc/native-callback/YOUR_CLIENT_ID", secureStore });`,
        swift: `// Package.swift: .package(url: "https://github.com/klavo-io/klavo-swift.git", from: "1.0.0")\nimport Foundation\nimport KlavoSwift\nlet client = KlavoClient(issuer: URL(string: "${cleanIssuer}")!, clientID: "YOUR_CLIENT_ID", redirectURI: URL(string: "${cleanIssuer}/oidc/native-callback/YOUR_CLIENT_ID")!)`,
        android: `// implementation("io.klavo:klavo-android:1.0.0")\nimport io.klavo.sdk.KlavoClient\nval client = KlavoClient(issuer = "${cleanIssuer}", clientId = "YOUR_CLIENT_ID", redirectUri = "${cleanIssuer}/oidc/native-callback/YOUR_CLIENT_ID", store = store)`,
      };
      return { framework: fw, snippet: map[fw] ?? map.mcp };
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export async function handleMcpMessage(
  msg: JsonRpcRequest,
  mgmt: KlavoManagementClient,
  issuer: string
): Promise<JsonRpcResponse | null> {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return {
      jsonrpc: "2.0",
      id: (msg as { id?: string | number | null })?.id ?? null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
    };
  }
  const method = String(msg.method ?? "");
  if (method.startsWith("notifications/") || msg.id === undefined || msg.id === null) {
    return null;
  }
  const params = msg.params && typeof msg.params === "object" ? msg.params : {};

  if (method === "initialize") {
    const requested = String(params.protocolVersion ?? SUPPORTED_PROTOCOL_VERSIONS[0]);
    const negotiated = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
      ? requested
      : SUPPORTED_PROTOCOL_VERSIONS[0];
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: negotiated,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "@klavo-io/mcp", version: KLAVO_MCP_VERSION },
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id: msg.id, result: {} };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id: msg.id, result: { tools: KLAVO_MCP_TOOLS } };
  }

  if (method === "tools/call") {
    const toolName = String(params.name ?? "");
    const toolArgs = params.arguments && typeof params.arguments === "object"
      ? (params.arguments as Record<string, unknown>)
      : {};
    try {
      const data = await callTool(mgmt, issuer, toolName, toolArgs);
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: `Error: ${err instanceof Error ? err.message : String(err)}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

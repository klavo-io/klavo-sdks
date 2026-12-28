/**
 * @klavo-io/node/mcp — RFC 9728 Protected Resource Metadata & Web-Standard MCP OAuth 2.1 guard.
 */

import { KlavoVerifier, type JwksDocument, type KlavoPrincipal } from "./index.js";

export interface KlavoMcpAuthOptions {
  issuer: string;
  resource: string;
  scopesSupported?: string[];
  resourceName?: string;
  allowDelegatedAgents?: boolean;
  allowInsecureHttp?: boolean;
  verifier?: KlavoVerifier;
  staticJwks?: JwksDocument;
  fetchImpl?: typeof fetch;
}

export interface KlavoMcpAuth {
  readonly issuer: string;
  readonly resource: string;
  readonly metadataUrl: string;
  readonly verifier: KlavoVerifier;
  protectedResourceMetadata(): Record<string, unknown>;
  metadataResponse(): Response;
  wwwAuthenticateHeader(opts?: {
    error?: string;
    errorDescription?: string;
    requiredScopes?: string[];
  }): string;
  authenticate(
    request: Request,
    opts?: { requiredScopes?: string[]; requiredPermissions?: string[] }
  ): Promise<{ principal: KlavoPrincipal; response?: undefined } | { principal?: undefined; response: Response }>;
}

function sanitizeHeaderParam(value: string): string {
  return value.replace(/[\r\n]/g, " ").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function buildMetadataUrl(resource: string): string {
  try {
    const parsed = new URL(resource);
    const suffix = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname.replace(/\/+$/, "") : "";
    return `${parsed.origin}/.well-known/oauth-protected-resource${suffix}`;
  } catch {
    return `${resource.replace(/\/+$/, "")}/.well-known/oauth-protected-resource`;
  }
}

export function createKlavoMcpAuth(options: KlavoMcpAuthOptions): KlavoMcpAuth {
  const issuer = options.issuer.replace(/\/+$/, "");
  const resource = options.resource;
  const allowDelegatedAgents = options.allowDelegatedAgents ?? true;
  const metadataUrl = buildMetadataUrl(resource);

  const verifier =
    options.verifier ??
    new KlavoVerifier({
      issuer,
      audience: resource,
      allowDelegatedAgents,
      allowInsecureHttp: options.allowInsecureHttp,
      staticJwks: options.staticJwks,
      fetchImpl: options.fetchImpl,
    });

  function protectedResourceMetadata(): Record<string, unknown> {
    const doc: Record<string, unknown> = {
      resource,
      authorization_servers: [issuer],
      bearer_methods_supported: ["header"],
    };
    if (options.scopesSupported?.length) {
      doc.scopes_supported = [...options.scopesSupported];
    }
    if (options.resourceName) {
      doc.resource_name = options.resourceName;
    }
    return doc;
  }

  function metadataResponse(): Response {
    return new Response(JSON.stringify(protectedResourceMetadata()), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }

  function wwwAuthenticateHeader(opts?: {
    error?: string;
    errorDescription?: string;
    requiredScopes?: string[];
  }): string {
    const parts = [`resource_metadata="${sanitizeHeaderParam(metadataUrl)}"`];
    if (opts?.error) parts.push(`error="${sanitizeHeaderParam(opts.error)}"`);
    if (opts?.errorDescription) {
      parts.push(`error_description="${sanitizeHeaderParam(opts.errorDescription)}"`);
    }
    if (opts?.requiredScopes?.length) {
      parts.push(`scope="${sanitizeHeaderParam(opts.requiredScopes.join(" "))}"`);
    }
    return `Bearer ${parts.join(", ")}`;
  }

  async function authenticate(
    request: Request,
    opts?: { requiredScopes?: string[]; requiredPermissions?: string[] }
  ): Promise<{ principal: KlavoPrincipal; response?: undefined } | { principal?: undefined; response: Response }> {
    const authHeader = request.headers.get("authorization") ?? "";
    const match = /^bearer\s+(.+)$/i.exec(authHeader);
    const token = match ? match[1].trim() : "";
    if (!token) {
      const msg = "Missing Bearer access token.";
      return {
        response: new Response(JSON.stringify({ error: "invalid_token", error_description: msg }), {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": wwwAuthenticateHeader({ error: "invalid_token", errorDescription: msg }),
          },
        }),
      };
    }

    let principal: KlavoPrincipal;
    try {
      principal = await verifier.verifyAccessToken(token);
      if (!allowDelegatedAgents && principal.isDelegatedAgent) {
        throw new Error("Delegated agent access tokens are not permitted for this resource.");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Invalid access token.";
      return {
        response: new Response(JSON.stringify({ error: "invalid_token", error_description: msg }), {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": wwwAuthenticateHeader({ error: "invalid_token", errorDescription: msg }),
          },
        }),
      };
    }

    const missingScopes = (opts?.requiredScopes ?? []).filter((s) => !principal.scopes.includes(s));
    const missingPerms = (opts?.requiredPermissions ?? []).filter(
      (p) => !principal.orgPermissions.includes(p)
    );
    if (missingScopes.length > 0 || missingPerms.length > 0) {
      const needed = [...(opts?.requiredScopes ?? []), ...(opts?.requiredPermissions ?? [])];
      const msg = `Missing required scope/permission: ${[...missingScopes, ...missingPerms].join(" ")}`;
      return {
        response: new Response(JSON.stringify({ error: "insufficient_scope", error_description: msg }), {
          status: 403,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": wwwAuthenticateHeader({
              error: "insufficient_scope",
              errorDescription: msg,
              requiredScopes: needed,
            }),
          },
        }),
      };
    }

    return { principal };
  }

  return {
    issuer,
    resource,
    metadataUrl,
    verifier,
    protectedResourceMetadata,
    metadataResponse,
    wwwAuthenticateHeader,
    authenticate,
  };
}

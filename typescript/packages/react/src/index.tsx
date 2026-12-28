import React, { createContext, useContext, useEffect, useMemo, useState } from "react";
import {
  KlavoClient,
  captureAttributionFromUrl,
  type KlavoAttributionParams,
  type KlavoMembership,
  type KlavoTokenSet,
} from "@klavo-io/js";

export { captureAttributionFromUrl, type KlavoAttributionParams };

export interface KlavoUser {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
}

export interface KlavoContextValue {
  client: KlavoClient;
  tokens: KlavoTokenSet | null;
  isAuthenticated: boolean;
  user: KlavoUser | null;
  principal: Record<string, unknown> | null;
  memberships: KlavoMembership[];
  activeOrgSlug: string | null;
  roles: string[];
  permissions: string[];
  hasPermission: (permission: string) => boolean;
  hasRole: (role: string) => boolean;
  switchOrganization: (orgSlugOrId: string) => Promise<void>;
  refreshMemberships: () => Promise<void>;
  getAccessToken: (opts?: { forceRefresh?: boolean }) => Promise<string | null>;
  login: (opts?: { organization?: string; attribution?: KlavoAttributionParams }) => Promise<void>;
  signup: (opts?: { organization?: string; attribution?: KlavoAttributionParams }) => Promise<void>;
  logout: () => void;
  accountPortalUrl: string;
  manageOrgUrl: string;
  getAccountPortalUrl: (options?: { returnTo?: string; includeClientId?: boolean }) => string;
  getOrgPortalUrl: (
    orgSlugOrOptions?: string | { orgSlug?: string; returnTo?: string; includeClientId?: boolean }
  ) => string;
}

const KlavoContext = createContext<KlavoContextValue | null>(null);

export interface KlavoProviderProps {
  issuer?: string;
  clientId?: string;
  redirectUri?: string;
  postLogoutRedirectUri?: string;
  scopes?: string;
  resource?: string;
  client?: KlavoClient;
  children: React.ReactNode;
}

export function KlavoProvider({
  issuer,
  clientId,
  redirectUri,
  postLogoutRedirectUri,
  scopes,
  resource,
  client: externalClient,
  children,
}: KlavoProviderProps) {
  const client = useMemo(() => {
    if (externalClient) return externalClient;
    if (!issuer || !clientId) {
      throw new Error("KlavoProvider requires 'issuer' and 'clientId' (or an injected 'client').");
    }
    const resolvedRedirectUri =
      redirectUri ??
      (typeof window !== "undefined" ? `${window.location.origin}/callback` : "http://localhost/callback");
    return new KlavoClient({
      issuer,
      clientId,
      redirectUri: resolvedRedirectUri,
      postLogoutRedirectUri,
      scope: scopes,
      resource,
    });
  }, [externalClient, issuer, clientId, redirectUri, postLogoutRedirectUri, scopes, resource]);

  const [tokens, setTokens] = useState<KlavoTokenSet | null>(() => client.getCachedTokens());
  const [memberships, setMemberships] = useState<KlavoMembership[]>([]);

  useEffect(() => {
    const unsub = client.onAuthStateChange(setTokens);
    return () => {
      unsub();
      if (!externalClient) {
        client.close();
      }
    };
  }, [client, externalClient]);

  const refreshMemberships = async () => {
    if (!client.getCachedTokens()) {
      setMemberships([]);
      return;
    }
    try {
      const res = await client.listMemberships();
      setMemberships(res.memberships);
    } catch {
      setMemberships([]);
    }
  };

  useEffect(() => {
    if (tokens) {
      void refreshMemberships();
    } else {
      setMemberships([]);
    }
  }, [tokens?.accessToken]);

  const isAuthenticated = Boolean(tokens?.accessToken);
  const principal: Record<string, unknown> | null = isAuthenticated ? (tokens?.claims ?? {}) : null;
  const user: KlavoUser | null = principal
    ? {
        sub: String(principal.sub ?? ""),
        email: typeof principal.email === "string" ? principal.email : undefined,
        email_verified: typeof principal.email_verified === "boolean" ? principal.email_verified : undefined,
        name: typeof principal.name === "string" ? principal.name : undefined,
        picture: typeof principal.picture === "string" ? principal.picture : undefined,
      }
    : null;

  const activeOrgSlug = principal && typeof principal.org_slug === "string" ? principal.org_slug : null;
  const permissions =
    principal && Array.isArray(principal.org_permissions)
      ? principal.org_permissions.filter((x): x is string => typeof x === "string")
      : [];
  const roles =
    principal && Array.isArray(principal.org_roles)
      ? principal.org_roles.filter((x): x is string => typeof x === "string")
      : principal && typeof principal.org_role === "string"
        ? [principal.org_role]
        : [];

  const switchOrganization = async (orgSlugOrId: string) => {
    await client.switchOrganization(orgSlugOrId);
  };

  const value: KlavoContextValue = {
    client,
    tokens,
    isAuthenticated,
    user,
    principal,
    memberships,
    activeOrgSlug,
    roles,
    permissions,
    hasPermission: (permission: string) => permissions.includes(permission),
    hasRole: (role: string) => roles.includes(role),
    switchOrganization,
    refreshMemberships,
    getAccessToken: (opts?: { forceRefresh?: boolean }) => client.getAccessToken(opts),
    login: (opts?: { organization?: string; attribution?: KlavoAttributionParams }) => client.signInRedirect(opts),
    signup: (opts?: { organization?: string; attribution?: KlavoAttributionParams }) => client.signUpRedirect(opts),
    logout: () => client.signOutRedirect(),
    accountPortalUrl: client.getAccountPortalUrl(
      typeof window !== "undefined" ? { returnTo: window.location.origin } : undefined
    ),
    manageOrgUrl: client.getOrgPortalUrl({
      orgSlug: activeOrgSlug ?? undefined,
      returnTo: typeof window !== "undefined" ? window.location.origin : undefined,
    }),
    getAccountPortalUrl: (opts) => client.getAccountPortalUrl(opts),
    getOrgPortalUrl: (opts) => client.getOrgPortalUrl(opts),
  };

  return <KlavoContext.Provider value={value}>{children}</KlavoContext.Provider>;
}

/** Single canonical React hook for Klavo auth, principal claims, and B2B organization RBAC. */
export function useKlavo(): KlavoContextValue {
  const ctx = useContext(KlavoContext);
  if (!ctx) throw new Error("useKlavo() must be rendered inside <KlavoProvider>.");
  return ctx;
}

export function RequirePermission({
  permission,
  role,
  fallback = null,
  children,
}: {
  permission?: string;
  role?: string;
  fallback?: React.ReactNode;
  children: React.ReactNode;
}) {
  const klavo = useKlavo();
  const allowed =
    (!permission || klavo.hasPermission(permission)) &&
    (!role || klavo.hasRole(role));
  return <>{allowed ? children : fallback}</>;
}

export function OrganizationSwitcher({
  className,
  onSwitch,
  onError,
}: {
  className?: string;
  onSwitch?: (orgSlug: string) => void;
  onError?: (error: unknown) => void;
}) {
  const klavo = useKlavo();
  if (!klavo.memberships.length) return null;
  return (
    <select
      aria-label="Switch workspace"
      className={className}
      value={klavo.activeOrgSlug ?? ""}
      onChange={(e) => {
        const slug = e.target.value;
        if (!slug) return;
        void (async () => {
          try {
            await klavo.switchOrganization(slug);
            onSwitch?.(slug);
          } catch (err) {
            onError?.(err);
          }
        })();
      }}
    >
      {klavo.memberships.map((m) => (
        <option key={m.id} value={m.organization.slug}>
          {m.organization.name} ({m.roles.join(", ")})
        </option>
      ))}
    </select>
  );
}

export function SignInButton({ children = "Sign in", className }: { children?: React.ReactNode; className?: string }) {
  const klavo = useKlavo();
  return (
    <button type="button" className={className} onClick={() => void klavo.login()}>
      {children}
    </button>
  );
}

export function SignUpButton({ children = "Create account", className }: { children?: React.ReactNode; className?: string }) {
  const klavo = useKlavo();
  return (
    <button type="button" className={className} onClick={() => void klavo.signup()}>
      {children}
    </button>
  );
}

export function UserButton({ className }: { className?: string }) {
  const klavo = useKlavo();
  if (!klavo.isAuthenticated) return <SignInButton className={className} />;
  const label = String(klavo.user?.email ?? klavo.user?.name ?? "Account");
  return (
    <div className={className} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <a href={klavo.accountPortalUrl}>{label}</a>
      {klavo.activeOrgSlug ? <a href={klavo.manageOrgUrl}>Workspace</a> : null}
      <button type="button" onClick={() => klavo.logout()}>Sign out</button>
    </div>
  );
}

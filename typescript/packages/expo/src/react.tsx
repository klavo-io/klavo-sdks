import * as React from "react";
import type { KlavoExpoClient } from "./client.js";
import type { KlavoExpoSession } from "./storage.js";

interface KlavoExpoContextValue {
  client: KlavoExpoClient;
  session: KlavoExpoSession | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  signIn: (opts?: { prompt?: "login" | "create"; organization?: string }) => Promise<KlavoExpoSession | null>;
  signUp: (opts?: { organization?: string }) => Promise<KlavoExpoSession | null>;
  signOut: () => Promise<void>;
  switchOrganization: (orgSlugOrId: string) => Promise<KlavoExpoSession>;
  hasPermission: (permission: string) => boolean;
  getAccountPortalUrl: (options?: { returnTo?: string }) => string;
  getOrgPortalUrl: (options?: { orgSlug?: string; returnTo?: string }) => string;
}

const KlavoExpoContext = React.createContext<KlavoExpoContextValue | null>(null);

export function KlavoExpoProvider({
  client,
  children,
}: {
  client: KlavoExpoClient;
  children: React.ReactNode;
}) {
  const [session, setSession] = React.useState<KlavoExpoSession | null>(client.getCachedSession());
  const [isLoading, setIsLoading] = React.useState(true);

  React.useEffect(() => {
    let active = true;
    const unsub = client.onAuthStateChange((next) => {
      if (active) setSession(next);
    });
    client.hydrate().finally(() => {
      if (active) setIsLoading(false);
    });
    return () => {
      active = false;
      unsub();
    };
  }, [client]);

  const value = React.useMemo<KlavoExpoContextValue>(
    () => ({
      client,
      session,
      isLoading,
      isAuthenticated: Boolean(session?.accessToken),
      signIn: (opts) => client.signIn(opts),
      signUp: (opts) => client.signUp(opts),
      signOut: () => client.signOut(),
      switchOrganization: (org) => client.switchOrganization(org),
      hasPermission: (perm) => Boolean(session?.orgPermissions.includes(perm)),
      getAccountPortalUrl: (opts) => client.getAccountPortalUrl(opts),
      getOrgPortalUrl: (opts) => client.getOrgPortalUrl(opts),
    }),
    [client, session, isLoading]
  );

  return React.createElement(KlavoExpoContext.Provider, { value }, children);
}

export function useKlavoAuth(): KlavoExpoContextValue {
  const ctx = React.useContext(KlavoExpoContext);
  if (!ctx) throw new Error("useKlavoAuth must be used inside <KlavoExpoProvider>.");
  return ctx;
}

export function useKlavoOrganization() {
  const { session, switchOrganization } = useKlavoAuth();
  return {
    orgId: session?.orgId,
    orgSlug: session?.orgSlug,
    orgName: session?.orgName,
    orgRole: session?.orgRole,
    orgRoles: session?.orgRoles ?? [],
    orgPermissions: session?.orgPermissions ?? [],
    switchOrganization,
  };
}

export function RequirePermission({
  permission,
  fallback = null,
  children,
}: {
  permission: string;
  fallback?: React.ReactNode;
  children: React.ReactNode;
}) {
  const { hasPermission } = useKlavoAuth();
  return React.createElement(React.Fragment, null, hasPermission(permission) ? children : fallback);
}

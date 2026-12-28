import 'dart:convert';

import 'pkce.dart';

/// RFC 8693 `act` claim for single-hop delegated AI agent workloads.
class KlavoActor {
  const KlavoActor({required this.sub, this.agentSlug, this.clientId});

  final String sub;
  final String? agentSlug;
  final String? clientId;

  Map<String, dynamic> toJson() => {
    'sub': sub,
    if (agentSlug != null) 'agent_slug': agentSlug,
    if (clientId != null) 'client_id': clientId,
  };

  factory KlavoActor.fromJson(Map<String, dynamic> json) => KlavoActor(
    sub: json['sub'] as String,
    agentSlug: json['agent_slug'] as String?,
    clientId: json['client_id'] as String?,
  );
}

/// Decoded RBAC principal parsed from a Klavo RFC 9068 `at+jwt` payload.
class KlavoPrincipal {
  const KlavoPrincipal({
    required this.sub,
    this.email,
    this.name,
    this.principalType = 'user',
    this.orgId,
    this.orgSlug,
    this.orgName,
    this.orgRole,
    this.orgRoles = const [],
    this.orgPermissions = const {},
    this.actor,
  });

  final String sub;
  final String? email;
  final String? name;
  final String principalType;
  final String? orgId;
  final String? orgSlug;
  final String? orgName;
  final String? orgRole;
  final List<String> orgRoles;
  final Set<String> orgPermissions;
  final KlavoActor? actor;

  bool get isDelegatedAgent =>
      principalType == 'delegated_agent' || actor != null;

  bool hasPermission(String permission) => orgPermissions.contains(permission);

  bool hasAnyPermission(Iterable<String> permissions) =>
      permissions.any(orgPermissions.contains);

  bool hasAllPermissions(Iterable<String> permissions) =>
      permissions.every(orgPermissions.contains);

  bool hasRole(String role) => orgRole == role || orgRoles.contains(role);

  Map<String, dynamic> toJson() => {
    'sub': sub,
    if (email != null) 'email': email,
    if (name != null) 'name': name,
    'principal_type': principalType,
    if (orgId != null) 'org_id': orgId,
    if (orgSlug != null) 'org_slug': orgSlug,
    if (orgName != null) 'org_name': orgName,
    if (orgRole != null) 'org_role': orgRole,
    'org_roles': orgRoles,
    'org_permissions': orgPermissions.toList(),
    if (actor != null) 'act': actor!.toJson(),
  };

  factory KlavoPrincipal.fromJson(Map<String, dynamic> json) => KlavoPrincipal(
    sub: json['sub'] as String,
    email: json['email'] as String?,
    name: json['name'] as String?,
    principalType: (json['principal_type'] as String?) ?? 'user',
    orgId: json['org_id'] as String?,
    orgSlug: json['org_slug'] as String?,
    orgName: json['org_name'] as String?,
    orgRole: json['org_role'] as String?,
    orgRoles:
        (json['org_roles'] as List<dynamic>?)
            ?.map((e) => e.toString())
            .toList() ??
        const [],
    orgPermissions:
        (json['org_permissions'] as List<dynamic>?)
            ?.map((e) => e.toString())
            .toSet() ??
        const {},
    actor: json['act'] is Map<String, dynamic>
        ? KlavoActor.fromJson(json['act'] as Map<String, dynamic>)
        : null,
  );

  /// Decode JWT payload claims for client-side UI gating (signatures verified server-side).
  static KlavoPrincipal? decodeUnsafe(String jwt) {
    final parts = jwt.split('.');
    if (parts.length != 3) return null;
    try {
      final decoded = utf8.decode(KlavoPkce.base64UrlDecodeNoPad(parts[1]));
      final raw = jsonDecode(decoded);
      if (raw is! Map<String, dynamic> || raw['sub'] is! String) return null;
      return KlavoPrincipal.fromJson(raw);
    } catch (_) {
      return null;
    }
  }
}

/// Persisted session snapshot (omits raw `id_token` to keep OS keystore payloads compact).
class KlavoSession {
  const KlavoSession({
    required this.accessToken,
    this.refreshToken,
    required this.expiresAt,
    this.scope,
    this.principal,
  });

  final String accessToken;
  final String? refreshToken;
  final DateTime expiresAt;
  final String? scope;
  final KlavoPrincipal? principal;

  bool isFresh({Duration leeway = const Duration(seconds: 30), DateTime? now}) {
    final ref = now ?? DateTime.now().toUtc();
    return expiresAt.toUtc().isAfter(ref.add(leeway));
  }

  Map<String, dynamic> toJson() => {
    'access_token': accessToken,
    if (refreshToken != null) 'refresh_token': refreshToken,
    'expires_at': expiresAt.toUtc().toIso8601String(),
    if (scope != null) 'scope': scope,
    if (principal != null) 'principal': principal!.toJson(),
  };

  factory KlavoSession.fromJson(Map<String, dynamic> json) => KlavoSession(
    accessToken: json['access_token'] as String,
    refreshToken: json['refresh_token'] as String?,
    expiresAt: DateTime.parse(json['expires_at'] as String).toUtc(),
    scope: json['scope'] as String?,
    principal: json['principal'] is Map<String, dynamic>
        ? KlavoPrincipal.fromJson(json['principal'] as Map<String, dynamic>)
        : null,
  );
}

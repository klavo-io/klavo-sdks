package io.klavo.sdk

import org.json.JSONObject

data class KlavoActor(
    val sub: String,
    val agentSlug: String? = null,
    val clientId: String? = null,
)

data class KlavoPrincipal(
    val sub: String,
    val email: String? = null,
    val name: String? = null,
    val principalType: String = "user",
    val orgId: String? = null,
    val orgSlug: String? = null,
    val orgName: String? = null,
    val orgRole: String? = null,
    val orgRoles: List<String> = emptyList(),
    val orgPermissions: Set<String> = emptySet(),
    val actor: KlavoActor? = null,
) {
    val isDelegatedAgent: Boolean
        get() = principalType == "delegated_agent" || actor != null

    fun hasPermission(permission: String): Boolean = orgPermissions.contains(permission)
    fun hasAnyPermission(permissions: Collection<String>): Boolean = permissions.any { orgPermissions.contains(it) }
    fun hasAllPermissions(permissions: Collection<String>): Boolean = permissions.all { orgPermissions.contains(it) }
    fun hasRole(role: String): Boolean = orgRole == role || orgRoles.contains(role)

    companion object {
        fun decodeUnsafe(jwt: String): KlavoPrincipal? {
            val parts = jwt.split(".")
            if (parts.size != 3) return null
            return try {
                val json = JSONObject(String(KlavoPkce.base64UrlDecode(parts[1]), Charsets.UTF_8))
                val sub = json.optString("sub", "")
                if (sub.isEmpty()) return null
                val role = json.optString("org_role").takeIf { it.isNotEmpty() }
                val rolesArr = json.optJSONArray("org_roles")
                val roles = if (rolesArr != null) {
                    (0 until rolesArr.length()).map { rolesArr.getString(it) }
                } else {
                    listOfNotNull(role)
                }
                val permsArr = json.optJSONArray("org_permissions")
                val perms = if (permsArr != null) {
                    (0 until permsArr.length()).map { permsArr.getString(it) }.toSet()
                } else {
                    emptySet()
                }
                val actObj = json.optJSONObject("act")
                val actor = actObj?.optString("sub")?.takeIf { it.isNotEmpty() }?.let {
                    KlavoActor(
                        sub = it,
                        agentSlug = actObj.optString("agent_slug").takeIf { s -> s.isNotEmpty() },
                        clientId = actObj.optString("client_id").takeIf { s -> s.isNotEmpty() },
                    )
                }
                KlavoPrincipal(
                    sub = sub,
                    email = json.optString("email").takeIf { it.isNotEmpty() },
                    name = json.optString("name").takeIf { it.isNotEmpty() },
                    principalType = json.optString("principal_type", "user"),
                    orgId = json.optString("org_id").takeIf { it.isNotEmpty() },
                    orgSlug = json.optString("org_slug").takeIf { it.isNotEmpty() },
                    orgName = json.optString("org_name").takeIf { it.isNotEmpty() },
                    orgRole = role,
                    orgRoles = roles,
                    orgPermissions = perms,
                    actor = actor,
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}

data class KlavoSession(
    val accessToken: String,
    val refreshToken: String?,
    val expiresAtEpochMs: Long,
    val scope: String? = null,
    val principal: KlavoPrincipal? = null,
) {
    fun isFresh(leewayMs: Long = 30_000L, nowMs: Long = System.currentTimeMillis()): Boolean =
        expiresAtEpochMs - leewayMs > nowMs

    /** Redact plaintext bearer and refresh tokens so logs never leak credentials. */
    override fun toString(): String =
        "KlavoSession(accessToken=[REDACTED], refreshToken=${if (refreshToken != null) "[REDACTED]" else "null"}, expiresAtEpochMs=$expiresAtEpochMs, scope=$scope, sub=${principal?.sub})"
}

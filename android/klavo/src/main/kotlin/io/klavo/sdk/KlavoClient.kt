package io.klavo.sdk

import android.content.Context
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest

const val KLAVO_ANDROID_VERSION = "1.0.0"

private val ORG_SLUG_RE = Regex("^[a-z0-9][a-z0-9_-]{0,63}$")
private val TERMINAL_REFRESH_ERRORS = setOf(
    "invalid_grant",
    "invalid_client",
    "unauthorized_client",
)

sealed class KlavoAuthState {
    data object Loading : KlavoAuthState()
    data object Unauthenticated : KlavoAuthState()
    data class Authenticated(val session: KlavoSession) : KlavoAuthState()
}

class KlavoAuthException(message: String, val code: String? = null) : RuntimeException(message)

fun interface KlavoHttpTransport {
    suspend fun postForm(url: String, form: Map<String, String>): Pair<Int, String>
}

class UrlConnectionTransport : KlavoHttpTransport {
    override suspend fun postForm(url: String, form: Map<String, String>): Pair<Int, String> =
        withContext(Dispatchers.IO) {
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                instanceFollowRedirects = false
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            }
            try {
                val body = form.entries.joinToString("&") { (k, v) ->
                    "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
                }
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                code to text
            } finally {
                conn.disconnect()
            }
        }
}

class KlavoClient(
    issuer: String,
    val clientId: String,
    val redirectUri: String,
    val scope: String = "openid profile email organizations offline_access",
    val resource: String? = null,
    val allowInsecureHttp: Boolean = false,
    private val store: KlavoTokenStore,
    private val transport: KlavoHttpTransport = UrlConnectionTransport(),
) {
    val issuer: String = issuer.trimEnd('/')
    private val issuerUri: URI = URI(this.issuer)
    private val refreshMutex = Mutex()
    private val _state = MutableStateFlow<KlavoAuthState>(KlavoAuthState.Loading)
    val state: StateFlow<KlavoAuthState> = _state.asStateFlow()

    init {
        val scheme = issuerUri.scheme?.lowercase()
        require(!issuerUri.host.isNullOrBlank()) { "Issuer must be a valid URL." }
        require(scheme == "https" || (allowInsecureHttp && scheme == "http")) {
            "Issuer must use HTTPS (set allowInsecureHttp = true for local development)."
        }
    }

    suspend fun hydrate(): KlavoSession? {
        val loaded = store.load()
        _state.value = if (loaded != null) KlavoAuthState.Authenticated(loaded) else KlavoAuthState.Unauthenticated
        return loaded
    }

    fun launchCustomTab(context: Context, pkce: KlavoPkce, prompt: String? = null, organization: String? = null) {
        val url = buildAuthorizeUrl(pkce, prompt, organization)
        CustomTabsIntent.Builder().build().launchUrl(context, Uri.parse(url))
    }

    fun buildAuthorizeUrl(pkce: KlavoPkce, prompt: String? = null, organization: String? = null): String {
        val params = linkedMapOf(
            "response_type" to "code",
            "client_id" to clientId,
            "redirect_uri" to redirectUri,
            "scope" to scope,
            "state" to pkce.state,
            "nonce" to pkce.nonce,
            "code_challenge" to pkce.challenge,
            "code_challenge_method" to "S256",
        )
        if (resource != null) params["resource"] = resource
        if (prompt != null) params["prompt"] = prompt
        if (organization != null) {
            if (!ORG_SLUG_RE.matches(organization)) {
                throw KlavoAuthException("Invalid organization slug or ID.", "invalid_org_slug")
            }
            params["organization"] = organization
        }
        val q = params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
        }
        return "$issuer/oidc/authorize?$q"
    }

    /** Enforce exact RFC 9207 `iss`, constant-time `state`, and optional fail-closed OIDC `nonce`. */
    @JvmOverloads
    suspend fun handleRedirectQuery(
        query: Map<String, String>,
        expectedState: String,
        codeVerifier: String,
        expectedNonce: String? = null,
        scopes: List<String>? = null,
    ): KlavoSession {
        val actualIss = query["iss"]
        if (actualIss == null || actualIss != issuer) {
            throw KlavoAuthException("Invalid or missing RFC 9207 iss parameter.", "invalid_issuer")
        }
        val actualState = query["state"]
        if (actualState == null || !MessageDigest.isEqual(
                actualState.toByteArray(Charsets.UTF_8),
                expectedState.toByteArray(Charsets.UTF_8),
            )
        ) {
            throw KlavoAuthException("OAuth state mismatch.", "state_mismatch")
        }
        val err = query["error"]
        if (err != null) {
            throw KlavoAuthException(query["error_description"] ?: err, err)
        }
        val code = query["code"]?.takeIf { it.isNotEmpty() }
            ?: throw KlavoAuthException("Missing authorization code.", "missing_code")

        val form = mutableMapOf(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to redirectUri,
            "client_id" to clientId,
            "code_verifier" to codeVerifier,
        )
        if (resource != null) form["resource"] = resource
        val session = exchangeForm(
            form,
            fallbackRefresh = null,
            expectedNonce = expectedNonce,
            scopes = scopes,
        )
        store.save(session)
        _state.value = KlavoAuthState.Authenticated(session)
        return session
    }

    /**
     * Mutex-serialized single-flight refresh preventing reuse family revocation.
     * Rethrows [CancellationException] and clears stored session strictly on terminal OAuth errors.
     */
    suspend fun getValidAccessToken(forceRefresh: Boolean = false): String {
        val current = (_state.value as? KlavoAuthState.Authenticated)?.session ?: store.load()
        if (!forceRefresh && current != null && current.isFresh()) {
            return current.accessToken
        }
        return refreshMutex.withLock {
            val latest = (_state.value as? KlavoAuthState.Authenticated)?.session ?: store.load()
            if (!forceRefresh && latest != null && latest.isFresh()) {
                return@withLock latest.accessToken
            }
            val refresh = latest?.refreshToken
                ?: throw KlavoAuthException("No refresh token available.", "no_refresh_token")
            val form = mutableMapOf(
                "grant_type" to "refresh_token",
                "refresh_token" to refresh,
                "client_id" to clientId,
            )
            if (resource != null) form["resource"] = resource
            try {
                val updated = exchangeForm(form, fallbackRefresh = refresh)
                store.save(updated)
                _state.value = KlavoAuthState.Authenticated(updated)
                updated.accessToken
            } catch (ex: CancellationException) {
                throw ex
            } catch (ex: KlavoAuthException) {
                if (ex.code in TERMINAL_REFRESH_ERRORS) {
                    store.clear()
                    _state.value = KlavoAuthState.Unauthenticated
                }
                throw ex
            }
        }
    }

    suspend fun switchOrganization(slugOrId: String): KlavoSession = refreshMutex.withLock {
        if (!ORG_SLUG_RE.matches(slugOrId)) {
            throw KlavoAuthException("Invalid organization slug or ID.", "invalid_org_slug")
        }
        val latest = (_state.value as? KlavoAuthState.Authenticated)?.session ?: store.load()
        val refresh = latest?.refreshToken
            ?: throw KlavoAuthException("No refresh token available.", "no_refresh_token")
        val form = mutableMapOf(
            "grant_type" to "refresh_token",
            "refresh_token" to refresh,
            "client_id" to clientId,
            "organization" to slugOrId,
        )
        if (resource != null) form["resource"] = resource
        val updated = exchangeForm(form, fallbackRefresh = refresh)
        store.save(updated)
        _state.value = KlavoAuthState.Authenticated(updated)
        updated
    }

    suspend fun signOut() {
        refreshMutex.withLock {
            val current = (_state.value as? KlavoAuthState.Authenticated)?.session ?: store.load()
            if (current?.refreshToken != null) {
                try {
                    transport.postForm("$issuer/oidc/revoke", mapOf("token" to current.refreshToken, "client_id" to clientId))
                } catch (_: Exception) {
                    // Best effort; local session always wiped.
                }
            }
            store.clear()
            _state.value = KlavoAuthState.Unauthenticated
        }
    }

    /** Origin-locked authenticated request against `/oidc/org/` endpoints. */
    suspend fun orgRequest(
        path: String,
        method: String = "GET",
        jsonBody: String? = null,
    ): Pair<Int, String> {
        if (!path.startsWith("/") || path.startsWith("//") || path.contains("\\")) {
            throw KlavoAuthException("API path must start with a single '/'.", "invalid_path")
        }
        val resolved = issuerUri.resolve(path)
        if (!resolved.scheme.equals(issuerUri.scheme, ignoreCase = true) ||
            !resolved.host.equals(issuerUri.host, ignoreCase = true) ||
            resolved.port != issuerUri.port
        ) {
            throw KlavoAuthException("API path must remain on the configured issuer origin.", "invalid_origin")
        }
        val token = getValidAccessToken()
        return withContext(Dispatchers.IO) {
            val conn = (resolved.toURL().openConnection() as HttpURLConnection).apply {
                requestMethod = method.uppercase()
                instanceFollowRedirects = false
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Authorization", "Bearer $token")
                setRequestProperty("Accept", "application/json")
                if (jsonBody != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                }
            }
            try {
                if (jsonBody != null) {
                    conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                code to text
            } finally {
                conn.disconnect()
            }
        }
    }

    /** Build the branded hosted `/flows/account/` URL string (safe for JVM unit tests without Android stubs). */
    fun accountPortalUrl(returnTo: String? = null): String {
        val sb = StringBuilder("$issuer/flows/account/?client_id=${URLEncoder.encode(clientId, "UTF-8")}")
        if (!returnTo.isNullOrEmpty()) {
            sb.append("&return_to=").append(URLEncoder.encode(returnTo, "UTF-8"))
        }
        return sb.toString()
    }

    /** Build the branded hosted `/flows/account/` Android [Uri]. */
    fun accountPortalUri(returnTo: String? = null): Uri = Uri.parse(accountPortalUrl(returnTo))

    /** Build the branded hosted `/flows/org/` (or `/flows/org/<slug>/`) URL string. */
    fun orgPortalUrl(orgSlug: String? = null, returnTo: String? = null): String {
        val trimmed = orgSlug?.trim()
        val base = if (
            trimmed.isNullOrEmpty() ||
            trimmed == "." ||
            trimmed == ".." ||
            trimmed.contains("/") ||
            trimmed.contains("\\") ||
            trimmed.contains("..")
        ) {
            "$issuer/flows/org/"
        } else {
            val encoded = URLEncoder.encode(trimmed, "UTF-8").replace("+", "%20")
            "$issuer/flows/org/$encoded/"
        }
        val sb = StringBuilder("$base?client_id=${URLEncoder.encode(clientId, "UTF-8")}")
        if (!returnTo.isNullOrEmpty()) {
            sb.append("&return_to=").append(URLEncoder.encode(returnTo, "UTF-8"))
        }
        return sb.toString()
    }

    /** Build the branded hosted `/flows/org/` Android [Uri]. */
    fun orgPortalUri(orgSlug: String? = null, returnTo: String? = null): Uri = Uri.parse(orgPortalUrl(orgSlug, returnTo))

    private suspend fun exchangeForm(
        form: Map<String, String>,
        fallbackRefresh: String?,
        expectedNonce: String? = null,
        scopes: List<String>? = null,
    ): KlavoSession {
        val (status, body) = transport.postForm("$issuer/oidc/token", form)
        val json = try {
            JSONObject(body)
        } catch (ex: JSONException) {
            throw KlavoAuthException("Invalid JSON response (HTTP $status): ${ex.message}", "invalid_json")
        }
        if (status !in 200..299) {
            val code = json.optString("error", "http_$status")
            throw KlavoAuthException(json.optString("error_description", code), code)
        }
        if (!expectedNonce.isNullOrEmpty()) {
            val effectiveScopes = scopes ?: scope.split(Regex("\\s+")).filter { it.isNotEmpty() }
            val rawIdToken = json.optString("id_token", "")
            if ("openid" in effectiveScopes) {
                if (rawIdToken.isEmpty()) {
                    throw KlavoAuthException("Missing id_token in authorization_code response.", "missing_id_token")
                }
                verifyIdTokenNonce(rawIdToken, expectedNonce)
            } else if (rawIdToken.isNotEmpty()) {
                verifyIdTokenNonce(rawIdToken, expectedNonce)
            }
        }
        val access = try {
            json.getString("access_token")
        } catch (ex: JSONException) {
            throw KlavoAuthException("Token response missing access_token.", "invalid_response")
        }
        val expiresIn = json.optLong("expires_in", 3600L)
        return KlavoSession(
            accessToken = access,
            refreshToken = json.optString("refresh_token").takeIf { it.isNotEmpty() } ?: fallbackRefresh,
            expiresAtEpochMs = System.currentTimeMillis() + expiresIn * 1000L,
            scope = json.optString("scope").takeIf { it.isNotEmpty() },
            principal = KlavoPrincipal.decodeUnsafe(access),
        )
    }

    private fun verifyIdTokenNonce(idToken: String, expectedNonce: String) {
        val parts = idToken.split('.')
        if (parts.size != 3) {
            throw KlavoAuthException("Malformed id_token JWT.", "invalid_id_token")
        }
        val payload = try {
            val decoded = String(KlavoPkce.base64UrlDecode(parts[1]), Charsets.UTF_8)
            JSONObject(decoded)
        } catch (_: Exception) {
            throw KlavoAuthException("Malformed id_token JWT.", "invalid_id_token")
        }
        val actualNonce = payload.optString("nonce", "")
        if (actualNonce.isEmpty() || !MessageDigest.isEqual(
                actualNonce.toByteArray(Charsets.UTF_8),
                expectedNonce.toByteArray(Charsets.UTF_8),
            )
        ) {
            throw KlavoAuthException("OIDC id_token nonce mismatch.", "nonce_mismatch")
        }
    }
}

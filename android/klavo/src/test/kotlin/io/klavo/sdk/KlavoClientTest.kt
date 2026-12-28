package io.klavo.sdk

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class KlavoClientTest {
    private fun fakeJwt(payload: JSONObject): String {
        val h = KlavoPkce.base64UrlNoPad("""{"alg":"RS256","typ":"at+jwt"}""".toByteArray())
        val p = KlavoPkce.base64UrlNoPad(payload.toString().toByteArray())
        return "$h.$p.sig"
    }

    private fun testClient(
        store: KlavoTokenStore = InMemoryTokenStore(null),
        transport: KlavoHttpTransport = KlavoHttpTransport { _, _ -> 500 to "{}" },
    ): KlavoClient = KlavoClient(
        issuer = "https://auth.klavo.test",
        clientId = "android-app",
        redirectUri = "https://auth.klavo.test/oidc/native-callback/android-app",
        store = store,
        transport = transport,
    )

    @Test
    fun rfc7636PkceMatchesVectorAndPureKotlinBase64RoundTrips() {
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", KlavoPkce.challengeFor(verifier))
        val samples = listOf(byteArrayOf(), byteArrayOf(1), byteArrayOf(1, 2), byteArrayOf(0, -1, 127, -128, 42))
        for (raw in samples) {
            assertArrayEquals(raw, KlavoPkce.base64UrlDecode(KlavoPkce.base64UrlNoPad(raw)))
        }
    }

    @Test
    fun sessionToStringRedactsPlaintextTokens() {
        val session = KlavoSession("secret-access-token", "secret-refresh-token", 12345L)
        val rendered = session.toString()
        assertFalse(rendered.contains("secret-access-token"))
        assertFalse(rendered.contains("secret-refresh-token"))
        assertTrue(rendered.contains("[REDACTED]"))
        assertEquals("1.0.0", KLAVO_ANDROID_VERSION)
    }

    @Test
    fun concurrentRefreshCoalescesAndPreservesSessionOnTransientAndCancel() = runTest {
        val count = AtomicInteger(0)
        val fresh = fakeJwt(JSONObject().put("sub", "u-1").put("org_permissions", listOf("orders:read")))
        val expired = fakeJwt(JSONObject().put("sub", "u-1"))
        val store = InMemoryTokenStore(
            KlavoSession(expired, "ref-old", System.currentTimeMillis() - 5000L)
        )

        // Transient 503 preserves stored refresh token
        val transientClient = testClient(
            store = store,
            transport = KlavoHttpTransport { _, _ -> 503 to """{"error":"server_error"}""" },
        )
        try {
            transientClient.getValidAccessToken()
            fail("Expected transient KlavoAuthException")
        } catch (ex: KlavoAuthException) {
            assertEquals("server_error", ex.code)
        }
        assertNotNull(store.load())

        // CancellationException rethrows without clearing stored session
        val cancelClient = testClient(
            store = store,
            transport = KlavoHttpTransport { _, _ -> throw CancellationException("cancelled") },
        )
        try {
            cancelClient.getValidAccessToken()
            fail("Expected CancellationException")
        } catch (_: CancellationException) {
            // expected
        }
        assertNotNull(store.load())

        // Concurrent refresh coalesces into 1 POST
        val client = testClient(
            store = store,
            transport = KlavoHttpTransport { _, form ->
                if (form["grant_type"] == "refresh_token") {
                    count.incrementAndGet()
                    delay(20)
                }
                200 to JSONObject().put("access_token", fresh).put("refresh_token", "ref-new").put("expires_in", 3600).toString()
            },
        )
        val tokens = (1..10).map { async { client.getValidAccessToken() } }.awaitAll()
        assertEquals(1, count.get())
        assertTrue(tokens.all { it == fresh })
    }

    @Test
    fun accountAndOrgPortalUrlsEncodeAndBlockTraversal() {
        val client = testClient()
        val acct = client.accountPortalUrl("https://app.klavo.test/settings")
        assertTrue(acct.startsWith("https://auth.klavo.test/flows/account/?client_id=android-app"))
        assertTrue(acct.contains("return_to=https%3A%2F%2Fapp.klavo.test%2Fsettings"))

        val validOrg = client.orgPortalUrl("acme-corp", "https://app.klavo.test")
        assertTrue(validOrg.startsWith("https://auth.klavo.test/flows/org/acme-corp/?client_id=android-app"))

        val spacedOrg = client.orgPortalUrl("my team")
        assertTrue(spacedOrg.startsWith("https://auth.klavo.test/flows/org/my%20team/?client_id=android-app"))

        for (unsafe in listOf("", "  ", ".", "..", "../portal", "acme/../admin", "acme/admin", "acme\\admin")) {
            val safe = client.orgPortalUrl(unsafe)
            assertEquals(
                "Unsafe orgSlug '$unsafe' must fall back to /flows/org/",
                "https://auth.klavo.test/flows/org/?client_id=android-app",
                safe,
            )
        }
    }

    @Test
    fun buildAuthorizeUrlIncludesPkcePromptAndOrg() {
        val pkce = KlavoPkce.generate()
        val url = testClient().buildAuthorizeUrl(pkce, prompt = "login", organization = "acme")
        assertTrue(url.startsWith("https://auth.klavo.test/oidc/authorize?"))
        assertTrue(url.contains("code_challenge_method=S256"))
        assertTrue(url.contains("prompt=login"))
        assertTrue(url.contains("organization=acme"))
    }

    @Test
    fun handleRedirectQueryEnforcesExactRfc9207IssuerAndStateAndOrgPath() = runTest {
        val client = testClient()
        for (badIss in listOf("https://evil.example", "https://auth.klavo.test/")) {
            try {
                client.handleRedirectQuery(
                    mapOf("iss" to badIss, "state" to "s1", "code" to "c1"),
                    expectedState = "s1",
                    codeVerifier = "v1",
                )
                fail("Expected invalid_issuer error for $badIss")
            } catch (ex: KlavoAuthException) {
                assertEquals("invalid_issuer", ex.code)
            }
        }

        try {
            client.handleRedirectQuery(
                mapOf("iss" to "https://auth.klavo.test", "state" to "wrong", "code" to "c1"),
                expectedState = "s1",
                codeVerifier = "v1",
            )
            fail("Expected state_mismatch error")
        } catch (ex: KlavoAuthException) {
            assertEquals("state_mismatch", ex.code)
        }

        for (unsafePath in listOf(".evil.com/x", "//evil.com/x", "oidc/org/current")) {
            try {
                client.orgRequest(unsafePath)
                fail("Expected invalid_path for $unsafePath")
            } catch (ex: KlavoAuthException) {
                assertEquals("invalid_path", ex.code)
            }
        }
    }

    @Test
    fun handleRedirectQueryValidatesNonceAndOrgSlugGuards() = runTest {
        val access = fakeJwt(JSONObject().put("sub", "u-and"))
        val badId = fakeJwt(JSONObject().put("sub", "u-and").put("nonce", "wrong"))
        val goodId = fakeJwt(JSONObject().put("sub", "u-and").put("nonce", "ok-nonce"))
        val query = mapOf("iss" to "https://auth.klavo.test", "state" to "s1", "code" to "c1")

        val missingClient = KlavoClient(
            issuer = "https://auth.klavo.test",
            clientId = "android-app",
            redirectUri = "https://auth.klavo.test/oidc/native-callback/android-app",
            store = InMemoryTokenStore(),
            transport = KlavoHttpTransport { _, _ -> 200 to """{"access_token":"$access","expires_in":300}""" },
        )
        try {
            missingClient.handleRedirectQuery(query, "s1", "v1", expectedNonce = "ok-nonce")
            fail("Expected missing_id_token")
        } catch (ex: KlavoAuthException) {
            assertEquals("missing_id_token", ex.code)
        }

        val badNonceClient = KlavoClient(
            issuer = "https://auth.klavo.test",
            clientId = "android-app",
            redirectUri = "https://auth.klavo.test/oidc/native-callback/android-app",
            store = InMemoryTokenStore(),
            transport = KlavoHttpTransport { _, _ -> 200 to """{"access_token":"$access","id_token":"$badId","expires_in":300}""" },
        )
        try {
            badNonceClient.handleRedirectQuery(query, "s1", "v1", expectedNonce = "ok-nonce")
            fail("Expected nonce_mismatch")
        } catch (ex: KlavoAuthException) {
            assertEquals("nonce_mismatch", ex.code)
        }

        val goodClient = KlavoClient(
            issuer = "https://auth.klavo.test",
            clientId = "android-app",
            redirectUri = "https://auth.klavo.test/oidc/native-callback/android-app",
            store = InMemoryTokenStore(),
            transport = KlavoHttpTransport { _, _ -> 200 to """{"access_token":"$access","id_token":"$goodId","refresh_token":"rt","expires_in":300}""" },
        )
        val session = goodClient.handleRedirectQuery(query, "s1", "v1", expectedNonce = "ok-nonce")
        assertEquals("u-and", session.principal?.sub)

        try {
            goodClient.buildAuthorizeUrl(KlavoPkce.generate(), organization = "../evil")
            fail("Expected invalid_org_slug")
        } catch (ex: KlavoAuthException) {
            assertEquals("invalid_org_slug", ex.code)
        }
        try {
            goodClient.switchOrganization("bad slug")
            fail("Expected invalid_org_slug")
        } catch (ex: KlavoAuthException) {
            assertEquals("invalid_org_slug", ex.code)
        }
    }
}

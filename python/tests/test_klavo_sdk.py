"""Unit and adversarial contract tests for the official klavo-io Python SDK."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

SDK_SRC = str(Path(__file__).resolve().parents[1] / "src")
if SDK_SRC not in sys.path:
    sys.path.insert(0, SDK_SRC)

from klavo import (  # noqa: E402
    KlavoInvalidTokenError,
    KlavoM2MClient,
    KlavoManagementClient,
    KlavoTokenExpiredError,
    KlavoVerifier,
    KlavoWebhookError,
    verify_webhook,
)


def _generate_rsa_keypair(kid: str = "klavo-key-1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["alg"] = "RS256"
    pub_jwk["use"] = "sig"
    return priv, {"keys": [pub_jwk]}


def _mint_jwt(priv, payload: dict, *, kid: str = "klavo-key-1", typ: str = "at+jwt", alg: str = "RS256"):
    return jwt.encode(payload, priv, algorithm=alg, headers={"kid": kid, "typ": typ})


ISSUER = "https://auth.klavo.test"
AUD = "https://api.acme.test/v1"


def test_verifier_accepts_valid_at_jwt_and_checks_org_claims():
    priv, jwks = _generate_rsa_keypair()
    now = int(time.time())
    tok = _mint_jwt(
        priv,
        {
            "iss": ISSUER,
            "sub": "user-123",
            "aud": AUD,
            "client_id": "app-1",
            "principal_type": "user",
            "scope": "openid organizations orders:read",
            "org_id": "org-1",
            "org_slug": "acme",
            "org_role": "member",
            "org_roles": ["member", "billing_ops"],
            "org_permissions": ["invoices:write", "orders:read"],
            "iat": now,
            "exp": now + 900,
        },
    )
    verifier = KlavoVerifier(issuer=ISSUER, audience=AUD, static_jwks=jwks)
    principal = verifier.verify_access_token(tok)
    assert principal.sub == "user-123"
    assert not principal.is_m2m
    assert principal.has_role("billing_ops")
    assert principal.has_permission("invoices:write")
    assert principal.has_all_permissions(["invoices:write", "orders:read"])
    assert principal.has_scope("organizations")


def test_verifier_rejects_id_token_wrong_aud_hs256_enc_keys_insecure_http_and_expired():
    priv, jwks = _generate_rsa_keypair()
    enc_jwk = dict(jwks["keys"][0], kid="enc-kid", use="enc")
    now = int(time.time())
    verifier = KlavoVerifier(issuer=ISSUER, audience=AUD, static_jwks={"keys": [jwks["keys"][0], enc_jwk]})

    # 1. ID token (typ="JWT") rejected
    id_tok = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": AUD, "iat": now, "exp": now + 300}, typ="JWT")
    with pytest.raises(KlavoInvalidTokenError, match="at\\+jwt"):
        verifier.verify_access_token(id_tok)

    # 2. Wrong audience rejected
    bad_aud = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": "https://other.api", "iat": now, "exp": now + 300})
    with pytest.raises(KlavoInvalidTokenError):
        verifier.verify_access_token(bad_aud)

    # 3. HS256 rejected before key lookup (>= 32-byte key avoids PyJWT InsecureKeyLengthWarning under -W error)
    hs_tok = jwt.encode({"iss": ISSUER, "sub": "u1", "aud": AUD, "iat": now, "exp": now + 300}, "hs256-test-signing-key-at-least-32-bytes-long", algorithm="HS256", headers={"typ": "at+jwt", "kid": "klavo-key-1"})
    with pytest.raises(KlavoInvalidTokenError, match="RS256"):
        verifier.verify_access_token(hs_tok)

    # 4. use=enc key ignored
    enc_tok = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": AUD, "iat": now, "exp": now + 300}, kid="enc-kid")
    with pytest.raises(KlavoInvalidTokenError, match="Unknown signing key"):
        verifier.verify_access_token(enc_tok)

    # 5. Expired token raises KlavoTokenExpiredError
    exp_tok = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": AUD, "iat": now - 600, "exp": now - 120})
    with pytest.raises(KlavoTokenExpiredError):
        verifier.verify_access_token(exp_tok)

    # 6. Empty audience and insecure HTTP issuer fail fast
    with pytest.raises(ValueError):
        KlavoVerifier(issuer=ISSUER, audience="", static_jwks=jwks)
    with pytest.raises(KlavoInvalidTokenError, match="HTTPS"):
        KlavoVerifier(issuer="http://insecure.example", audience=AUD)


def test_unknown_kid_cooldown_and_async_jwks_lock():
    from klavo.jwks import AsyncJWKSCache

    priv, jwks = _generate_rsa_keypair(kid="known-kid")
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={"jwks_uri": f"{ISSUER}/.well-known/jwks.json"})
        return httpx.Response(200, json=jwks)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    verifier = KlavoVerifier(
        issuer=ISSUER,
        audience=AUD,
        jwks_uri=f"{ISSUER}/.well-known/jwks.json",
        unknown_kid_cooldown_seconds=60.0,
        http_client=client,
    )
    now = int(time.time())
    bad_kid_tok = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": AUD, "iat": now, "exp": now + 300}, kid="ghost-1")
    for _ in range(5):
        with pytest.raises(KlavoInvalidTokenError, match="Unknown signing key"):
            verifier.verify_access_token(bad_kid_tok)
    assert verifier.jwks.fetch_count == 1

    # Concurrent AsyncJWKSCache cold-start fetches serialize to exactly 1 HTTP request
    async def _run_async_cache() -> None:
        async_calls = {"n": 0}

        async def async_handler(request: httpx.Request) -> httpx.Response:
            async_calls["n"] += 1
            await asyncio.sleep(0.02)
            return httpx.Response(200, json=jwks)

        async with httpx.AsyncClient(transport=httpx.MockTransport(async_handler)) as ac:
            cache = AsyncJWKSCache(ISSUER, jwks_uri=f"{ISSUER}/.well-known/jwks.json", http_client=ac)
            results = await asyncio.gather(*[cache.get_key("known-kid") for _ in range(8)])
            assert len(results) == 8
            assert async_calls["n"] == 1
            # Cross-origin discovered jwks_uri rejected
            bad_disc = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, json={"jwks_uri": "https://evil.example/jwks.json"})
                )
            )
            try:
                evil_cache = AsyncJWKSCache(ISSUER, http_client=bad_disc)
                with pytest.raises(KlavoInvalidTokenError, match="origin"):
                    await evil_cache.get_key("known-kid")
            finally:
                await bad_disc.aclose()

    asyncio.run(_run_async_cache())


def test_jwks_cache_pools_owned_client_and_recovers_across_event_loops(monkeypatch):
    from klavo.jwks import AsyncJWKSCache, JWKSCache

    _, jwks = _generate_rsa_keypair(kid="pool-kid")
    created_sync = []
    created_async = []
    orig_client = httpx.Client
    orig_async_client = httpx.AsyncClient

    def fake_sync_client(*args, **kwargs):
        c = orig_client(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json=jwks)),
            timeout=kwargs.get("timeout", 5.0),
            follow_redirects=kwargs.get("follow_redirects", False),
        )
        created_sync.append(c)
        return c

    def fake_async_client(*args, **kwargs):
        c = orig_async_client(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json=jwks)),
            timeout=kwargs.get("timeout", 5.0),
            follow_redirects=kwargs.get("follow_redirects", False),
        )
        created_async.append(c)
        return c

    monkeypatch.setattr(httpx, "Client", fake_sync_client)
    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)

    sync_cache = JWKSCache(ISSUER, jwks_uri=f"{ISSUER}/.well-known/jwks.json", ttl_seconds=0.0, unknown_kid_cooldown_seconds=0.0)
    sync_cache.get_key("pool-kid")
    sync_cache.get_key("pool-kid")
    assert len(created_sync) == 1
    assert sync_cache._owns_client is True
    sync_cache.close()
    assert created_sync[0].is_closed is True
    assert sync_cache._http_client is None

    async_cache = AsyncJWKSCache(ISSUER, jwks_uri=f"{ISSUER}/.well-known/jwks.json", ttl_seconds=0.0, unknown_kid_cooldown_seconds=0.0)

    async def _fetch_once() -> None:
        await async_cache.get_key("pool-kid")
        await async_cache.get_key("pool-kid")

    asyncio.run(_fetch_once())
    assert len(created_async) == 1
    # Second sequential event loop recreates owned AsyncClient instead of raising Event loop is closed
    asyncio.run(_fetch_once())
    assert len(created_async) == 2

    async def _close_async() -> None:
        await async_cache.aclose()

    asyncio.run(_close_async())
    assert async_cache._http_client is None


def test_m2m_client_caches_token_and_management_sync_permissions_and_seg_guard():
    seen = {"token_calls": 0, "patch_body": None}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oidc/token":
            seen["token_calls"] += 1
            return httpx.Response(200, json={"access_token": f"tok-{seen['token_calls']}", "expires_in": 900})
        if request.method == "PATCH" and request.url.path == "/api/v1/clients/cid-1/":
            assert request.headers["Authorization"] == "Bearer klavo_mgmt_abc_xyz"
            seen["patch_body"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"client": {"id": "cid-1", "defined_permissions": seen["patch_body"]["defined_permissions"]}})
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(502, text="<html>Bad Gateway</html>")

    http = httpx.Client(transport=httpx.MockTransport(handler))
    m2m = KlavoM2MClient(issuer=ISSUER, client_id="svc", client_secret="sec", resource=AUD, http_client=http)
    assert m2m.get_access_token() == "tok-1"
    assert m2m.get_access_token() == "tok-1"
    assert seen["token_calls"] == 1
    assert m2m.get_access_token(force_refresh=True) == "tok-2"

    mgmt = KlavoManagementClient(issuer=ISSUER, console_url="https://console.klavo.test", api_key="klavo_mgmt_abc_xyz", http_client=http)
    assert mgmt.base_url == "https://console.klavo.test"
    res = mgmt.sync_client_permissions("cid-1", [{"key": "orders:read", "label": "Read orders", "description": ""}])
    assert res["client"]["defined_permissions"][0]["key"] == "orders:read"
    assert mgmt.clients.delete("cid-1") == {}
    with pytest.raises(ValueError, match="Invalid"):
        mgmt.clients.get("..")
    with pytest.raises(ValueError, match="Invalid"):
        mgmt.keys.revoke("a/b")
    with pytest.raises(Exception, match="Bad Gateway"):
        mgmt.list_siem_streams()


def test_webhook_verification_replay_ascii_digits_utf8_and_multi_v1():
    secret = "whsec_unit_test"
    body = json.dumps({"event": "organization.member_added", "data": {"email": "a@b.com"}})
    now = 1_750_000_000
    sig = hmac.new(secret.encode(), f"{now}.{body}".encode(), hashlib.sha256).hexdigest()

    decoded = verify_webhook(body, {"X-Klavo-Signature": f"t={now},v1=deadbeef,v1={sig}"}, secret, now_timestamp=now + 60)
    assert decoded["event"] == "organization.member_added"

    # Replayed (> 300s old) rejected
    with pytest.raises(KlavoWebhookError, match="tolerance"):
        verify_webhook(body, {"X-Klavo-Signature": f"t={now},v1={sig}"}, secret, now_timestamp=now + 301)

    # Tampered body rejected
    with pytest.raises(KlavoWebhookError, match="digest"):
        verify_webhook(body + " ", {"X-Klavo-Signature": f"t={now},v1={sig}"}, secret, now_timestamp=now + 10)

    # Unicode superscript digit rejected cleanly as KlavoWebhookError
    with pytest.raises(KlavoWebhookError, match="Malformed"):
        verify_webhook(body, {"X-Klavo-Signature": f"t=²,v1={sig}"}, secret, now_timestamp=now)

    # Invalid UTF-8 bytes rejected cleanly as KlavoWebhookError
    with pytest.raises(KlavoWebhookError, match="UTF-8"):
        verify_webhook(b"\xff\xfe", {"X-Klavo-Signature": f"t={now},v1={sig}"}, secret, now_timestamp=now)


def test_verifier_supports_es256_and_blocks_cross_alg_confusion():
    es_priv = ec.generate_private_key(ec.SECP256R1())
    es_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(es_priv.public_key()))
    es_jwk.update({"kid": "es-kid-1", "alg": "ES256", "use": "sig"})

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    rsa_jwk.update({"kid": "rsa-kid-1", "alg": "RS256", "use": "sig"})

    verifier = KlavoVerifier(issuer=ISSUER, audience=AUD, static_jwks={"keys": [es_jwk, rsa_jwk]})
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": "u1", "aud": AUD, "iat": now, "exp": now + 300}

    es_tok = jwt.encode(claims, es_priv, algorithm="ES256", headers={"kid": "es-kid-1", "typ": "at+jwt"})
    assert verifier.verify_access_token(es_tok).sub == "u1"

    bad_mix = jwt.encode(claims, rsa_priv, algorithm="RS256", headers={"kid": "es-kid-1", "typ": "at+jwt"})
    with pytest.raises(KlavoInvalidTokenError):
        verifier.verify_access_token(bad_mix)


def test_management_compliance_and_entitlement_sync_methods():
    from klavo.management import AsyncKlavoManagementClient

    seen: list[tuple[str, str, dict | None, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer klavo_mgmt_test_key"
        body = json.loads(request.content.decode()) if request.content else None
        seen.append((request.method, request.url.path, body, str(request.url.query.decode())))
        return httpx.Response(200, json={"ok": True, "path": request.url.path, "body": body})

    sample_key_a = "sample_entitlement_key_alpha"
    sample_key_b = "sample_entitlement_key_beta"

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        with KlavoManagementClient(issuer=ISSUER, api_key="klavo_mgmt_test_key", http_client=http) as mgmt:
            assert mgmt.verify_audit_chain()["ok"] is True
            assert mgmt.list_siem_streams()["ok"] is True
            assert mgmt.create_siem_stream({"name": "splunk", "endpoint_url": "https://siem.acme.test/ingest"})["body"]["name"] == "splunk"
            assert mgmt.export_user_gdpr_data("u-42")["ok"] is True
            erased = mgmt.erase_user_gdpr_data("u-42", "alice@acme.test", "GDPR Art. 17")
            assert erased["body"] == {"confirm_email": "alice@acme.test", "reason": "GDPR Art. 17"}
            assert mgmt.get_license()["ok"] is True
            assert mgmt.activate_license(sample_key_a)["body"] == {"license_key": sample_key_a}
            assert mgmt.remove_license()["ok"] is True
            assert mgmt.get_billing_usage(period="2026-12")["ok"] is True

    assert [item[:2] for item in seen] == [
        ("GET", "/api/v1/audit-logs/verify/"),
        ("GET", "/api/v1/siem-streams/"),
        ("POST", "/api/v1/siem-streams/"),
        ("GET", "/api/v1/users/u-42/gdpr-export/"),
        ("POST", "/api/v1/users/u-42/gdpr-erase/"),
        ("GET", "/api/v1/license/"),
        ("PUT", "/api/v1/license/"),
        ("DELETE", "/api/v1/license/"),
        ("GET", "/api/v1/billing/usage/"),
    ]
    assert seen[-1][3] == "period=2026-12"

    async def _run_async() -> None:
        seen.clear()
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as ahttp:
            async with AsyncKlavoManagementClient(issuer=ISSUER, api_key="klavo_mgmt_test_key", http_client=ahttp) as amgmt:
                assert (await amgmt.verify_audit_chain())["ok"] is True
                assert (await amgmt.list_siem_streams())["ok"] is True
                assert (await amgmt.create_siem_stream({"name": "datadog", "endpoint_url": "https://siem.acme.test/dd"}))["body"]["name"] == "datadog"
                assert (await amgmt.export_user_gdpr_data("u-42"))["ok"] is True
                aerased = await amgmt.erase_user_gdpr_data("u-42", "alice@acme.test", "DPDP erasure")
                assert aerased["body"] == {"confirm_email": "alice@acme.test", "reason": "DPDP erasure"}
                assert (await amgmt.get_license())["ok"] is True
                assert (await amgmt.activate_license(sample_key_b))["body"] == {"license_key": sample_key_b}
                assert (await amgmt.remove_license())["ok"] is True
                assert (await amgmt.get_billing_usage(period="2026-12"))["ok"] is True

    asyncio.run(_run_async())
    assert [item[:2] for item in seen] == [
        ("GET", "/api/v1/audit-logs/verify/"),
        ("GET", "/api/v1/siem-streams/"),
        ("POST", "/api/v1/siem-streams/"),
        ("GET", "/api/v1/users/u-42/gdpr-export/"),
        ("POST", "/api/v1/users/u-42/gdpr-erase/"),
        ("GET", "/api/v1/license/"),
        ("PUT", "/api/v1/license/"),
        ("DELETE", "/api/v1/license/"),
        ("GET", "/api/v1/billing/usage/"),
    ]
    assert seen[-1][3] == "period=2026-12"


def test_agent_client_split_host_console_url_and_mcp_hardening():
    from klavo.agent import AsyncKlavoAgentClient, KlavoAgentClient
    from klavo.mcp import KlavoMCPAuth
    from klavo.types import KlavoPermissionError

    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if request.url.path == "/oidc/token":
            return httpx.Response(200, json={"access_token": "delegated.at"})
        if request.url.path == "/api/v1/vault/tokens/":
            return httpx.Response(200, json={"provider": "slack", "access_token": "xoxb-vault"})
        return httpx.Response(404)

    console_url = "https://console.klavo.test"
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        agent = KlavoAgentClient(
            issuer=ISSUER,
            console_url=console_url,
            agent_secret="klavo_agent_01234567_secret",
            http_client=http,
        )
        assert agent.exchange_token("user.tok")["access_token"] == "delegated.at"
        assert agent.get_tool_token("user.tok", "slack")["access_token"] == "xoxb-vault"

    async def _run_async() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as ahttp:
            aagent = AsyncKlavoAgentClient(
                issuer=ISSUER,
                console_url=console_url,
                agent_secret="klavo_agent_01234567_secret",
                http_client=ahttp,
            )
            assert (await aagent.exchange_token("user.tok"))["access_token"] == "delegated.at"
            assert (await aagent.get_tool_token("user.tok", "slack"))["access_token"] == "xoxb-vault"

    asyncio.run(_run_async())
    assert seen_urls == [
        f"{ISSUER}/oidc/token",
        f"{console_url}/api/v1/vault/tokens/",
        f"{ISSUER}/oidc/token",
        f"{console_url}/api/v1/vault/tokens/",
    ]

    priv, jwks = _generate_rsa_keypair()
    now = int(time.time())
    tok_no_scope = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": AUD, "scope": "openid", "iat": now, "exp": now + 300})
    tok_with_scope = _mint_jwt(priv, {"iss": ISSUER, "sub": "u1", "aud": AUD, "scope": "orders:read", "iat": now, "exp": now + 300})

    mcp = KlavoMCPAuth(issuer=ISSUER, resource=AUD, required_scopes=["orders:read"], static_jwks=jwks)
    assert mcp.scopes_supported == ["orders:read"]
    assert mcp.metadata_url == "https://api.acme.test/.well-known/oauth-protected-resource/v1"

    # CRLF + backslash + non-Latin-1 header sanitization never raises UnicodeEncodeError
    hdr = mcp.www_authenticate_header(error="invalid_token", error_description="bad\r\n\\tok\u2603")
    assert "\r" not in hdr and "\n" not in hdr
    hdr.encode("latin-1")

    async def _run_mcp_checks() -> None:
        with pytest.raises(KlavoPermissionError, match="orders:read"):
            await mcp.verify_authorization_header(f"Bearer {tok_no_scope}")
        assert (await mcp.verify_authorization_header(f"bearer {tok_with_scope}")).sub == "u1"
        # Explicit empty list opts out of instance default
        assert (await mcp.verify_authorization_header(f"Bearer {tok_no_scope}", required_scopes=[])).sub == "u1"

        async def ok_app(scope, receive, send):
            body = b'{"ok":true}'
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})

        async def call_asgi(app, auth_hdr: str | None, method: str = "POST") -> tuple[int, dict[str, str], bytes]:
            hdrs = [(b"authorization", auth_hdr.encode("latin1"))] if auth_hdr else []
            events: list[dict] = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg):
                events.append(msg)

            await app({"type": "http", "method": method, "path": "/mcp", "headers": hdrs}, receive, send)
            start = events[0]
            return start["status"], {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}, events[1]["body"]

        guarded = mcp.protect_asgi(ok_app)
        st401, h401, _ = await call_asgi(guarded, None)
        assert st401 == 401 and "resource_metadata=" in h401["www-authenticate"]
        st_head, _, head_body = await call_asgi(guarded, None, method="HEAD")
        assert st_head == 401 and head_body == b""
        st403, h403, _ = await call_asgi(guarded, f"Bearer {tok_no_scope}")
        assert st403 == 403 and "orders:read" in h403["www-authenticate"]
        st200, _, _ = await call_asgi(guarded, f"Bearer {tok_with_scope}")
        assert st200 == 200
        opt_out = mcp.protect_asgi(ok_app, required_scopes=[])
        st_opt, _, _ = await call_asgi(opt_out, f"Bearer {tok_no_scope}")
        assert st_opt == 200

    asyncio.run(_run_mcp_checks())


def test_sdk_version_and_py_typed_marker():
    import klavo

    assert klavo.__version__ == "1.0.0"
    assert (Path(klavo.__file__).parent / "py.typed").is_file()


def test_portal_url_helpers():
    from klavo import KlavoVerifier, build_account_portal_url, build_org_portal_url

    acct = build_account_portal_url("https://auth.klavo.test/", client_id="app-1", return_to="https://app.test/settings")
    assert acct == "https://auth.klavo.test/flows/account/?client_id=app-1&return_to=https%3A%2F%2Fapp.test%2Fsettings"
    org = build_org_portal_url("https://auth.klavo.test", org_slug="acme", client_id="app-1", return_to="https://app.test")
    assert org == "https://auth.klavo.test/flows/org/acme/?client_id=app-1&return_to=https%3A%2F%2Fapp.test"
    with pytest.raises(ValueError):
        build_org_portal_url("https://auth.klavo.test", org_slug="../bad")
    verifier = KlavoVerifier(issuer="https://auth.klavo.test", audience="urn:test:v1")
    assert verifier.account_portal_url(client_id="app-1").startswith("https://auth.klavo.test/flows/account/?client_id=app-1")
    assert verifier.org_portal_url(org_slug="acme").startswith("https://auth.klavo.test/flows/org/acme/")

"""Tests for Python klavo.mcp (RFC 9728 protect_mcp), KlavoAgentClient (RFC 8693), and act parsing."""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from klavo import (
    AsyncKlavoAgentClient,
    KlavoAgentClient,
    KlavoInvalidTokenError,
    KlavoMCPAuth,
    KlavoVerifier,
)


def _generate_rsa_and_jwks(kid: str = "test-kid-1"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["alg"] = "RS256"
    pub_jwk["use"] = "sig"
    return priv_pem, {"keys": [pub_jwk]}


def _mint_at_jwt(priv_pem: bytes, *, issuer: str, audience: str, extra: dict | None = None, kid: str = "test-kid-1") -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "sub": "user-123",
        "aud": audience,
        "client_id": "client-1",
        "iat": now,
        "exp": now + 600,
        "scope": "orders:read",
        "principal_type": "delegated_agent",
        "org_id": "org-1",
        "org_slug": "acme",
        "org_permissions": ["orders:read"],
        "act": {"sub": "agent:ag-1", "agent_slug": "order-bot", "client_id": "client-1"},
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, priv_pem, algorithm="RS256", headers={"typ": "at+jwt", "kid": kid})


def test_verifier_parses_actor_and_enforces_allow_delegated_agents():
    issuer = "https://auth.klavo.test"
    aud = "https://mcp.acme.test"
    priv_pem, jwks = _generate_rsa_and_jwks()
    token = _mint_at_jwt(priv_pem, issuer=issuer, audience=aud)

    verifier_ok = KlavoVerifier(issuer=issuer, audience=aud, static_jwks=jwks)
    principal = verifier_ok.verify_access_token(token)
    assert principal.is_delegated_agent is True
    assert principal.actor is not None
    assert principal.actor.sub == "agent:ag-1"
    assert principal.actor.agent_slug == "order-bot"
    assert principal.has_permission("orders:read")

    verifier_block = KlavoVerifier(issuer=issuer, audience=aud, static_jwks=jwks, allow_delegated_agents=False)
    with pytest.raises(KlavoInvalidTokenError):
        verifier_block.verify_access_token(token)


def test_klavo_mcp_auth_rfc9728_and_asgi_wrapper():
    issuer = "https://auth.klavo.test"
    resource = "https://mcp.acme.test/v1"
    priv_pem, jwks = _generate_rsa_and_jwks()
    delegated = _mint_at_jwt(priv_pem, issuer=issuer, audience=resource)
    wrong_aud = _mint_at_jwt(priv_pem, issuer=issuer, audience="https://other.acme.test")

    mcp_auth = KlavoMCPAuth(
        issuer=issuer,
        resource=resource,
        scopes_supported=["orders:read", "orders:write"],
        resource_name="Acme MCP",
        static_jwks=jwks,
    )

    async def dummy_app(scope, receive, send):
        body = json.dumps({"sub": scope["klavo_principal"].sub, "act": scope["klavo_principal"].actor.sub}).encode()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})

    protected = mcp_auth.protect_asgi(dummy_app, required_permissions=["orders:read"])
    protected_strict = mcp_auth.protect_asgi(dummy_app, required_permissions=["orders:write"])
    no_agents = KlavoMCPAuth(issuer=issuer, resource=resource, allow_delegated_agents=False, static_jwks=jwks).protect_asgi(dummy_app)

    async def call_asgi(app, path: str, auth_header: str | None = None):
        headers = []
        if auth_header:
            headers.append((b"authorization", auth_header.encode("latin1")))
        events = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            events.append(msg)

        await app({"type": "http", "method": "GET", "path": path, "headers": headers}, receive, send)
        start = events[0]
        body = json.loads(events[1]["body"].decode())
        hdrs = {k.decode().lower(): v.decode() for k, v in start["headers"]}
        return start["status"], hdrs, body

    async def run():
        # Metadata endpoint
        st, hdrs, body = await call_asgi(protected, "/.well-known/oauth-protected-resource")
        assert st == 200
        assert body["resource"] == resource
        assert body["authorization_servers"] == [issuer]
        assert hdrs["access-control-allow-origin"] == "*"

        # Missing token -> 401 + WWW-Authenticate
        st, hdrs, _ = await call_asgi(protected, "/mcp")
        assert st == 401
        assert 'resource_metadata="https://mcp.acme.test/.well-known/oauth-protected-resource/v1"' in hdrs["www-authenticate"]

        # Wrong audience -> 401
        st, _, _ = await call_asgi(protected, "/mcp", f"Bearer {wrong_aud}")
        assert st == 401

        # Valid delegated token -> 200
        st, _, body = await call_asgi(protected, "/mcp", f"Bearer {delegated}")
        assert st == 200
        assert body == {"sub": "user-123", "act": "agent:ag-1"}

        # Missing permission -> 403 + insufficient_scope
        st, hdrs, _ = await call_asgi(protected_strict, "/mcp", f"Bearer {delegated}")
        assert st == 403
        assert 'error="insufficient_scope"' in hdrs["www-authenticate"]
        assert 'scope="orders:write"' in hdrs["www-authenticate"]

        # allow_delegated_agents=False -> 401
        st, _, _ = await call_asgi(no_agents, "/mcp", f"Bearer {delegated}")
        assert st == 401

    asyncio.run(run())


def test_agent_client_sync_and_async_rfc8693():
    captured: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request.content.decode())
        return httpx.Response(
            200,
            json={
                "access_token": "delegated.jwt.token",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": 300,
            },
        )

    transport = httpx.MockTransport(handler)
    sync_client = KlavoAgentClient(
        issuer="https://auth.klavo.test",
        agent_secret="klavo_agent_12345678_secret",
        default_resource="https://mcp.acme.test/v1",
        http_client=httpx.Client(transport=transport),
    )
    res = sync_client.exchange_token("user.access.jwt", scopes=["orders:read"])
    assert res["access_token"] == "delegated.jwt.token"
    assert "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange" in captured[0]
    assert "actor_token=klavo_agent_12345678_secret" in captured[0]

    async def run_async():
        async_client = AsyncKlavoAgentClient(
            issuer="https://auth.klavo.test",
            agent_secret="klavo_agent_12345678_secret",
            http_client=httpx.AsyncClient(transport=transport),
        )
        return await async_client.exchange_token("user.access.jwt", resource="https://mcp.acme.test/v1")

    res2 = asyncio.run(run_async())
    assert res2["expires_in"] == 300

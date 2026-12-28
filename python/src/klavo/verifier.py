"""Strict RFC 9068 RS256 / ES256 at+jwt access token verifier."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import jwt

from .jwks import DEFAULT_JWKS_TTL_SECONDS, UNKNOWN_KID_COOLDOWN_SECONDS, AsyncJWKSCache, JWKSCache
from .types import KlavoActor, KlavoInvalidTokenError, KlavoPrincipal, KlavoTokenExpiredError


SUPPORTED_ALGORITHMS = frozenset({"RS256", "ES256"})


def _validate_header_and_build_principal(
    token: str,
    key_entry: tuple[str, Any],
    *,
    issuer: str,
    audience: str | Sequence[str],
    leeway_seconds: float,
    allow_delegated_agents: bool = True,
) -> KlavoPrincipal:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise KlavoInvalidTokenError(f"Malformed JWT header: {exc}") from exc

    expected_alg, key = key_entry
    alg = header.get("alg")
    if alg not in SUPPORTED_ALGORITHMS or alg != expected_alg:
        raise KlavoInvalidTokenError(
            f"Disallowed or mismatched JWT algorithm '{alg}'; expected '{expected_alg}'."
        )
    typ = header.get("typ")
    if typ != "at+jwt":
        raise KlavoInvalidTokenError(f"Invalid JWT typ '{typ}'; expected 'at+jwt' (ID tokens rejected).")

    try:
        claims = jwt.decode(
            token,
            key=key,
            algorithms=[expected_alg],
            issuer=issuer.rstrip("/"),
            audience=audience,
            leeway=leeway_seconds,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise KlavoTokenExpiredError("Access token has expired.") from exc
    except jwt.PyJWTError as exc:
        raise KlavoInvalidTokenError(f"JWT verification failed: {exc}") from exc

    raw_aud = claims.get("aud")
    aud_tuple = (str(raw_aud),) if isinstance(raw_aud, str) else tuple(str(x) for x in (raw_aud or []))
    raw_scope = claims.get("scope", "")
    scopes = frozenset(raw_scope.split()) if isinstance(raw_scope, str) else frozenset()
    raw_amr = claims.get("amr")
    amr = tuple(str(x) for x in raw_amr) if isinstance(raw_amr, list) else ()
    raw_roles = claims.get("org_roles")
    org_roles = tuple(str(x) for x in raw_roles) if isinstance(raw_roles, list) else (
        (str(claims["org_role"]),) if claims.get("org_role") else ()
    )
    raw_perms = claims.get("org_permissions")
    org_perms = frozenset(str(x) for x in raw_perms) if isinstance(raw_perms, list) else frozenset()

    raw_act = claims.get("act")
    actor: KlavoActor | None = None
    if isinstance(raw_act, dict) and raw_act.get("sub"):
        actor = KlavoActor(
            sub=str(raw_act["sub"]),
            agent_slug=str(raw_act["agent_slug"]) if raw_act.get("agent_slug") else None,
            client_id=str(raw_act["client_id"]) if raw_act.get("client_id") else None,
        )

    principal = KlavoPrincipal(
        sub=str(claims["sub"]),
        iss=str(claims["iss"]),
        client_id=str(claims.get("client_id", "")),
        aud=aud_tuple,
        principal_type=str(claims.get("principal_type", "user")),
        jti=str(claims["jti"]) if claims.get("jti") else None,
        scopes=scopes,
        amr=amr,
        org_id=str(claims["org_id"]) if claims.get("org_id") else None,
        org_slug=str(claims["org_slug"]) if claims.get("org_slug") else None,
        org_name=str(claims["org_name"]) if claims.get("org_name") else None,
        org_role=str(claims["org_role"]) if claims.get("org_role") else None,
        org_roles=org_roles,
        org_permissions=org_perms,
        actor=actor,
        claims=dict(claims),
    )
    if not allow_delegated_agents and principal.is_delegated_agent:
        raise KlavoInvalidTokenError("Delegated agent access tokens are not permitted for this resource.")
    return principal


def _extract_kid_after_header_guard(token: str) -> str:
    if not isinstance(token, str) or not token.strip():
        raise KlavoInvalidTokenError("Missing access token.")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise KlavoInvalidTokenError(f"Malformed JWT header: {exc}") from exc
    if header.get("alg") not in SUPPORTED_ALGORITHMS:
        raise KlavoInvalidTokenError(
            f"Disallowed JWT algorithm '{header.get('alg')}'; expected one of RS256, ES256."
        )
    if header.get("typ") != "at+jwt":
        raise KlavoInvalidTokenError(f"Invalid JWT typ '{header.get('typ')}'; expected 'at+jwt' (ID tokens rejected).")
    kid = header.get("kid")
    if not kid or not isinstance(kid, str):
        raise KlavoInvalidTokenError("JWT header is missing required 'kid'.")
    return kid


class KlavoVerifier:
    """Synchronous RS256 ``at+jwt`` verifier with mandatory audience validation."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        jwks_uri: str | None = None,
        ttl_seconds: float = DEFAULT_JWKS_TTL_SECONDS,
        unknown_kid_cooldown_seconds: float = UNKNOWN_KID_COOLDOWN_SECONDS,
        leeway_seconds: float = 30.0,
        allow_insecure_http: bool = False,
        allow_delegated_agents: bool = True,
        static_jwks: dict[str, Any] | None = None,
        http_client: Any = None,
    ) -> None:
        if not audience or (isinstance(audience, str) and not audience.strip()):
            raise ValueError("audience is mandatory and cannot be empty.")
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.leeway_seconds = leeway_seconds
        self.allow_delegated_agents = allow_delegated_agents
        self.jwks = JWKSCache(
            self.issuer,
            jwks_uri=jwks_uri,
            ttl_seconds=ttl_seconds,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            allow_insecure_http=allow_insecure_http,
            static_jwks=static_jwks,
            http_client=http_client,
        )

    def close(self) -> None:
        self.jwks.close()

    def __enter__(self) -> KlavoVerifier:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def verify_access_token(self, token: str) -> KlavoPrincipal:
        kid = _extract_kid_after_header_guard(token)
        key = self.jwks.get_key(kid)
        return _validate_header_and_build_principal(
            token,
            key,
            issuer=self.issuer,
            audience=self.audience,
            leeway_seconds=self.leeway_seconds,
            allow_delegated_agents=self.allow_delegated_agents,
        )

    def account_portal_url(self, *, client_id: str | None = None, return_to: str | None = None) -> str:
        from .urls import build_account_portal_url

        return build_account_portal_url(self.issuer, client_id=client_id, return_to=return_to)

    def org_portal_url(
        self,
        *,
        org_slug: str | None = None,
        client_id: str | None = None,
        return_to: str | None = None,
    ) -> str:
        from .urls import build_org_portal_url

        return build_org_portal_url(self.issuer, org_slug=org_slug, client_id=client_id, return_to=return_to)


class AsyncKlavoVerifier:
    """Asynchronous RS256 ``at+jwt`` verifier with mandatory audience validation."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        jwks_uri: str | None = None,
        ttl_seconds: float = DEFAULT_JWKS_TTL_SECONDS,
        unknown_kid_cooldown_seconds: float = UNKNOWN_KID_COOLDOWN_SECONDS,
        leeway_seconds: float = 30.0,
        allow_insecure_http: bool = False,
        allow_delegated_agents: bool = True,
        static_jwks: dict[str, Any] | None = None,
        http_client: Any = None,
    ) -> None:
        if not audience or (isinstance(audience, str) and not audience.strip()):
            raise ValueError("audience is mandatory and cannot be empty.")
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.leeway_seconds = leeway_seconds
        self.allow_delegated_agents = allow_delegated_agents
        self.jwks = AsyncJWKSCache(
            self.issuer,
            jwks_uri=jwks_uri,
            ttl_seconds=ttl_seconds,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            allow_insecure_http=allow_insecure_http,
            static_jwks=static_jwks,
            http_client=http_client,
        )

    async def aclose(self) -> None:
        await self.jwks.aclose()

    async def __aenter__(self) -> AsyncKlavoVerifier:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def verify_access_token(self, token: str) -> KlavoPrincipal:
        kid = _extract_kid_after_header_guard(token)
        key = await self.jwks.get_key(kid)
        return _validate_header_and_build_principal(
            token,
            key,
            issuer=self.issuer,
            audience=self.audience,
            leeway_seconds=self.leeway_seconds,
            allow_delegated_agents=self.allow_delegated_agents,
        )

    def account_portal_url(self, *, client_id: str | None = None, return_to: str | None = None) -> str:
        from .urls import build_account_portal_url

        return build_account_portal_url(self.issuer, client_id=client_id, return_to=return_to)

    def org_portal_url(
        self,
        *,
        org_slug: str | None = None,
        client_id: str | None = None,
        return_to: str | None = None,
    ) -> str:
        from .urls import build_org_portal_url

        return build_org_portal_url(self.issuer, org_slug=org_slug, client_id=client_id, return_to=return_to)

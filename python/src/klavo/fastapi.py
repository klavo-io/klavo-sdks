"""FastAPI dependencies for Klavo RS256/ES256 at+jwt verification & RBAC."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from .types import KlavoAuthError, KlavoPrincipal
from .verifier import AsyncKlavoVerifier


class KlavoAuth:
    """FastAPI auth dependency factory bound to one issuer and audience."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        jwks_uri: str | None = None,
        allow_insecure_http: bool = False,
        static_jwks: dict[str, Any] | None = None,
        verifier: AsyncKlavoVerifier | None = None,
    ) -> None:
        self.verifier = verifier or AsyncKlavoVerifier(
            issuer=issuer,
            audience=audience,
            jwks_uri=jwks_uri,
            allow_insecure_http=allow_insecure_http,
            static_jwks=static_jwks,
        )

    async def _extract_and_verify(self, authorization: str | None) -> KlavoPrincipal:
        from fastapi import HTTPException

        if not authorization:
            raise HTTPException(
                status_code=401,
                detail="Missing Bearer access token.",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        parts = authorization.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise HTTPException(
                status_code=401,
                detail="Missing Bearer access token.",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        token = parts[1].strip()
        try:
            return await self.verifier.verify_access_token(token)
        except KlavoAuthError as exc:
            raise HTTPException(
                status_code=401,
                detail=str(exc),
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            ) from exc

    def require_user(self) -> Callable[..., Any]:
        """Require a valid user-bound ``at+jwt`` (rejects M2M tokens)."""
        return self.require(allow_m2m=False)

    def require(
        self,
        *,
        permissions: Sequence[str] = (),
        any_permission: Sequence[str] = (),
        roles: Sequence[str] = (),
        scopes: Sequence[str] = (),
        allow_m2m: bool = False,
    ) -> Callable[..., Any]:
        """Build a FastAPI dependency enforcing token validity, permissions, roles & scopes."""
        from fastapi import Header, HTTPException

        async def _dependency(authorization: str | None = Header(default=None)) -> KlavoPrincipal:
            principal = await self._extract_and_verify(authorization)
            if not allow_m2m and principal.is_m2m:
                raise HTTPException(
                    status_code=403,
                    detail="Machine-to-machine tokens are not allowed on this endpoint.",
                )
            if permissions and not principal.has_all_permissions(list(permissions)):
                raise HTTPException(status_code=403, detail="Missing required permission(s).")
            if any_permission and not principal.has_any_permission(list(any_permission)):
                raise HTTPException(status_code=403, detail="Missing required permission.")
            if roles and not any(principal.has_role(r) for r in roles):
                raise HTTPException(status_code=403, detail="Missing required organization role.")
            if scopes and not all(principal.has_scope(s) for s in scopes):
                raise HTTPException(status_code=403, detail="Missing required OAuth scope(s).")
            return principal

        return _dependency

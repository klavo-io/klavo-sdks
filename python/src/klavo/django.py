"""Django REST Framework authentication and permission helpers for Klavo."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .types import KlavoAuthError, KlavoPrincipal
from .verifier import KlavoVerifier

try:
    from rest_framework.authentication import BaseAuthentication as _DRFBaseAuthentication
except ImportError:
    _DRFBaseAuthentication = object  # type: ignore[assignment,misc]


@dataclass(frozen=True)
class KlavoAuthenticatedUser:
    """Lightweight DRF ``request.user`` wrapper around a verified ``KlavoPrincipal``."""

    principal: KlavoPrincipal

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False

    @property
    def id(self) -> str:
        return self.principal.sub

    @property
    def sub(self) -> str:
        return self.principal.sub

    @property
    def email(self) -> str:
        return str(self.principal.claims.get("email", ""))

    @property
    def org_id(self) -> str | None:
        return self.principal.org_id

    @property
    def org_slug(self) -> str | None:
        return self.principal.org_slug

    @property
    def org_role(self) -> str | None:
        return self.principal.org_role

    @property
    def org_roles(self) -> tuple[str, ...]:
        return self.principal.org_roles

    @property
    def org_permissions(self) -> frozenset[str]:
        return self.principal.org_permissions


class KlavoJWTAuthentication(_DRFBaseAuthentication):
    """DRF authentication class verifying RFC 9068 RS256/ES256 ``at+jwt`` tokens.

    Configure ``KLAVO_ISSUER`` and ``KLAVO_AUDIENCE`` in Django settings, or pass
    ``verifier`` directly in subclasses.
    """

    keyword = "Bearer"
    verifier: KlavoVerifier | None = None

    def _get_verifier(self) -> KlavoVerifier:
        if self.verifier is not None:
            return self.verifier
        from django.conf import settings

        issuer = getattr(settings, "KLAVO_ISSUER", getattr(settings, "OIDC_ISSUER_URL", ""))
        audience = getattr(settings, "KLAVO_AUDIENCE", "")
        jwks_uri = getattr(settings, "KLAVO_JWKS_URI", None)
        allow_insecure_http = bool(getattr(settings, "KLAVO_ALLOW_INSECURE_HTTP", False))
        self.verifier = KlavoVerifier(
            issuer=issuer,
            audience=audience,
            jwks_uri=jwks_uri,
            allow_insecure_http=allow_insecure_http,
        )
        return self.verifier

    def authenticate(self, request: Any) -> tuple[KlavoAuthenticatedUser, KlavoPrincipal] | None:
        from rest_framework.exceptions import AuthenticationFailed

        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if not auth_header:
            return None
        parts = auth_header.split()
        if len(parts) != 2 or parts[0].lower() != self.keyword.lower():
            return None
        try:
            principal = self._get_verifier().verify_access_token(parts[1])
        except KlavoAuthError as exc:
            raise AuthenticationFailed(str(exc)) from exc
        return KlavoAuthenticatedUser(principal), principal

    def authenticate_header(self, request: Any) -> str:
        return 'Bearer realm="Klavo"'


def RequireKlavoPermissions(*permissions: str, allow_m2m: bool = False) -> type:
    """Factory returning a DRF permission class enforcing Klavo org permissions."""
    from rest_framework.permissions import BasePermission

    class _KlavoPermission(BasePermission):
        message = "Insufficient Klavo permissions."

        def has_permission(self, request: Any, view: Any) -> bool:
            principal = getattr(request, "auth", None)
            if not isinstance(principal, KlavoPrincipal):
                return False
            if not allow_m2m and principal.is_m2m:
                return False
            if permissions and not principal.has_all_permissions(list(permissions)):
                return False
            return True

    _KlavoPermission.__name__ = f"RequireKlavoPermissions_{'_'.join(p.replace(':', '_') for p in permissions) or 'auth'}"
    return _KlavoPermission

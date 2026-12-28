"""Core types and exceptions for the official Klavo Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class KlavoError(Exception):
    """Base exception for all Klavo SDK errors."""


class KlavoAuthError(KlavoError):
    """Authentication failure (HTTP 401)."""


class KlavoTokenExpiredError(KlavoAuthError):
    """Raised when a JWT access token has expired."""


class KlavoInvalidTokenError(KlavoAuthError):
    """Raised when a JWT fails signature, header, typ, issuer, or audience checks."""


class KlavoPermissionError(KlavoError):
    """Authorization failure (HTTP 403)."""


class KlavoWebhookError(KlavoError):
    """Raised when webhook signature verification or timestamp tolerance fails."""


class KlavoApiError(KlavoError):
    """Raised on non-2xx responses from the Klavo Management or OIDC APIs."""

    def __init__(self, message: str, *, status_code: int, error: str = "", payload: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error = error
        self.payload = payload


@dataclass(frozen=True)
class KlavoActor:
    """RFC 8693 ``act`` claim describing the delegated AI agent workload."""

    sub: str
    agent_slug: str | None = None
    client_id: str | None = None


@dataclass(frozen=True)
class KlavoPrincipal:
    """Verified principal decoded from a Klavo RFC 9068 ``at+jwt`` access token."""

    sub: str
    iss: str
    client_id: str
    aud: tuple[str, ...]
    principal_type: str = "user"
    jti: str | None = None
    scopes: frozenset[str] = field(default_factory=frozenset)
    amr: tuple[str, ...] = field(default_factory=tuple)
    org_id: str | None = None
    org_slug: str | None = None
    org_name: str | None = None
    org_role: str | None = None
    org_roles: tuple[str, ...] = field(default_factory=tuple)
    org_permissions: frozenset[str] = field(default_factory=frozenset)
    actor: KlavoActor | None = None
    claims: dict[str, Any] = field(default_factory=dict)

    @property
    def is_m2m(self) -> bool:
        """Return True for machine-to-machine ``client_credentials`` tokens."""
        return self.principal_type == "client"

    @property
    def is_delegated_agent(self) -> bool:
        """Return True for RFC 8693 single-hop delegated agent tokens."""
        return self.principal_type == "delegated_agent" or self.actor is not None

    def has_permission(self, permission: str) -> bool:
        return permission in self.org_permissions

    def has_any_permission(self, permissions: list[str] | tuple[str, ...] | set[str]) -> bool:
        return any(p in self.org_permissions for p in permissions)

    def has_all_permissions(self, permissions: list[str] | tuple[str, ...] | set[str]) -> bool:
        return all(p in self.org_permissions for p in permissions)

    def has_role(self, role: str) -> bool:
        if self.org_role == role:
            return True
        return role in self.org_roles

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

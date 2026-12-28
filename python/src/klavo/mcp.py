"""RFC 9728 Protected Resource Metadata & ASGI/FastAPI MCP OAuth 2.1 guard."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

from .types import KlavoAuthError, KlavoPermissionError, KlavoPrincipal
from .verifier import AsyncKlavoVerifier


def _build_metadata_url(resource: str) -> tuple[str, str]:
    parsed = urlsplit(resource)
    path_suffix = parsed.path.rstrip("/") if parsed.path and parsed.path != "/" else ""
    metadata_path = f"/.well-known/oauth-protected-resource{path_suffix}"
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}{metadata_path}", metadata_path
    return f"{resource.rstrip('/')}{metadata_path}", metadata_path


def _sanitize_header_param(value: str) -> str:
    cleaned = value.replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


class KlavoMCPAuth:
    """Protect any Python MCP server (FastMCP / Starlette / FastAPI / ASGI) with Klavo OAuth 2.1."""

    def __init__(
        self,
        *,
        issuer: str,
        resource: str,
        required_scopes: Sequence[str] | None = None,
        scopes_supported: Sequence[str] | None = None,
        resource_name: str | None = None,
        allow_insecure_http: bool = False,
        allow_delegated_agents: bool = True,
        verifier: AsyncKlavoVerifier | None = None,
        static_jwks: dict[str, Any] | None = None,
        http_client: Any = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.resource = resource
        self.required_scopes = list(required_scopes) if required_scopes is not None else []
        self.scopes_supported = (
            list(scopes_supported) if scopes_supported is not None else list(self.required_scopes)
        )
        self.resource_name = resource_name
        self.allow_delegated_agents = allow_delegated_agents
        self.metadata_url, self._metadata_path = _build_metadata_url(resource)
        self.verifier = verifier or AsyncKlavoVerifier(
            issuer=self.issuer,
            audience=self.resource,
            allow_insecure_http=allow_insecure_http,
            allow_delegated_agents=allow_delegated_agents,
            static_jwks=static_jwks,
            http_client=http_client,
        )

    def protected_resource_metadata(self) -> dict[str, Any]:
        """Return RFC 9728 OAuth 2.0 Protected Resource Metadata document."""
        doc: dict[str, Any] = {
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
        }
        if self.scopes_supported:
            doc["scopes_supported"] = list(self.scopes_supported)
        if self.resource_name:
            doc["resource_name"] = self.resource_name
        return doc

    def www_authenticate_header(
        self,
        *,
        error: str | None = None,
        error_description: str | None = None,
        required_scopes: Sequence[str] | None = None,
    ) -> str:
        """Build RFC 9728-compliant ``WWW-Authenticate: Bearer ...`` header value."""
        parts = [f'resource_metadata="{_sanitize_header_param(self.metadata_url)}"']
        if error:
            parts.append(f'error="{_sanitize_header_param(error)}"')
        if error_description:
            parts.append(f'error_description="{_sanitize_header_param(error_description)}"')
        if required_scopes:
            parts.append(f'scope="{_sanitize_header_param(" ".join(required_scopes))}"')
        return f"Bearer {', '.join(parts)}"

    async def verify_authorization_header(
        self,
        auth_header: str | None,
        *,
        required_scopes: Sequence[str] | None = None,
        required_permissions: Sequence[str] | None = None,
    ) -> KlavoPrincipal:
        if not auth_header:
            raise KlavoAuthError("Missing Bearer access token.")
        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise KlavoAuthError("Missing Bearer access token.")
        token = parts[1].strip()
        principal = await self.verifier.verify_access_token(token)
        if not self.allow_delegated_agents and principal.is_delegated_agent:
            raise KlavoAuthError("Delegated agent access tokens are not permitted for this resource.")
        if required_scopes is None:
            required_scopes = self.required_scopes
        if required_scopes and not all(s in principal.scopes for s in required_scopes):
            raise KlavoPermissionError(f"Missing required scope(s): {' '.join(required_scopes)}")
        if required_permissions and not all(p in principal.org_permissions for p in required_permissions):
            raise KlavoPermissionError(f"Missing required permission(s): {' '.join(required_permissions)}")
        return principal

    def fastapi_router(self) -> Any:
        """Return a FastAPI APIRouter serving RFC 9728 protected-resource metadata."""
        from fastapi import APIRouter
        from fastapi.responses import JSONResponse

        router = APIRouter()

        @router.get("/.well-known/oauth-protected-resource")
        async def oauth_protected_resource() -> JSONResponse:
            return JSONResponse(self.protected_resource_metadata())

        if self._metadata_path != "/.well-known/oauth-protected-resource":
            @router.get(self._metadata_path)
            async def oauth_protected_resource_scoped() -> JSONResponse:
                return JSONResponse(self.protected_resource_metadata())

        return router

    def protect_asgi(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        required_scopes: Sequence[str] | None = None,
        required_permissions: Sequence[str] | None = None,
    ) -> Callable[..., Awaitable[None]]:
        """Wrap an ASGI 3 MCP app with RFC 9728 metadata + Bearer ``at+jwt`` enforcement.

        Args:
            app: Target ASGI 3 callable.
            required_scopes: Optional override of instance default ``required_scopes`` (pass ``[]`` to opt out).
            required_permissions: Optional organization permissions required on the verified principal.
        """

        async def _send_json(
            send: Callable[..., Awaitable[None]],
            status: int,
            body: dict[str, Any],
            *,
            method: str = "GET",
            headers: list[tuple[bytes, bytes]] | None = None,
        ) -> None:
            raw = json.dumps(body).encode("utf-8")
            hdrs: list[tuple[bytes, bytes]] = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(raw)).encode("ascii")),
            ]
            if headers:
                hdrs.extend(headers)
            await send({"type": "http.response.start", "status": status, "headers": hdrs})
            await send({"type": "http.response.body", "body": b"" if method == "HEAD" else raw})

        async def middleware(
            scope: dict[str, Any],
            receive: Callable[..., Awaitable[Any]],
            send: Callable[..., Awaitable[None]],
        ) -> None:
            if scope.get("type") != "http":
                await app(scope, receive, send)
                return
            path = scope.get("path", "")
            method = scope.get("method", "GET").upper()
            if path in ("/.well-known/oauth-protected-resource", self._metadata_path) and method in ("GET", "HEAD"):
                await _send_json(
                    send,
                    200,
                    self.protected_resource_metadata(),
                    method=method,
                    headers=[(b"access-control-allow-origin", b"*")],
                )
                return

            headers_map = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
            auth_header = headers_map.get("authorization")
            effective_scopes = self.required_scopes if required_scopes is None else required_scopes
            try:
                principal = await self.verify_authorization_header(
                    auth_header,
                    required_scopes=effective_scopes,
                    required_permissions=required_permissions,
                )
            except KlavoAuthError as exc:
                chal = self.www_authenticate_header(error="invalid_token", error_description=str(exc))
                await _send_json(
                    send,
                    401,
                    {"error": "invalid_token", "error_description": str(exc)},
                    method=method,
                    headers=[(b"www-authenticate", chal.encode("latin-1", errors="replace"))],
                )
                return
            except KlavoPermissionError as exc:
                needed = list(effective_scopes) + list(required_permissions or [])
                chal = self.www_authenticate_header(
                    error="insufficient_scope",
                    error_description=str(exc),
                    required_scopes=needed or None,
                )
                await _send_json(
                    send,
                    403,
                    {"error": "insufficient_scope", "error_description": str(exc)},
                    method=method,
                    headers=[(b"www-authenticate", chal.encode("latin-1", errors="replace"))],
                )
                return

            scope["klavo_principal"] = principal
            await app(scope, receive, send)

        return middleware

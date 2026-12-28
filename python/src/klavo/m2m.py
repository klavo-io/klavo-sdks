"""Machine-to-machine OAuth 2.1 client_credentials token provider with caching."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import httpx

from .types import KlavoApiError


class KlavoM2MClient:
    """Thread-safe cached ``client_credentials`` token provider (refreshes 30s pre-expiry)."""

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str,
        resource: str | None = None,
        scope: str | None = None,
        refresh_buffer_seconds: float = 30.0,
        timeout: float = 10.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.resource = resource
        self.scope = scope
        self.refresh_buffer_seconds = refresh_buffer_seconds
        self.timeout = timeout
        self._http_client = http_client
        self._lock = threading.Lock()
        self._access_token: str | None = None
        self._expires_at: float = 0.0

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._access_token is not None
                and now < (self._expires_at - self.refresh_buffer_seconds)
            ):
                return self._access_token

            data: dict[str, str] = {"grant_type": "client_credentials"}
            if self.resource:
                data["resource"] = self.resource
            if self.scope:
                data["scope"] = self.scope

            url = f"{self.issuer}/oidc/token"
            if self._http_client is not None:
                resp = self._http_client.post(url, data=data, auth=(self.client_id, self.client_secret))
            else:
                with httpx.Client(timeout=self.timeout) as client:
                    resp = client.post(url, data=data, auth=(self.client_id, self.client_secret))

            if resp.status_code >= 400:
                body = _safe_json(resp)
                raise KlavoApiError(
                    body.get("error_description") or body.get("error") or f"M2M token error ({resp.status_code})",
                    status_code=resp.status_code,
                    error=str(body.get("error", "")),
                    payload=body,
                )

            payload = resp.json()
            token = str(payload["access_token"])
            expires_in = float(payload.get("expires_in", 3600))
            self._access_token = token
            self._expires_at = time.monotonic() + expires_in
            return token


class AsyncKlavoM2MClient:
    """Async cached ``client_credentials`` token provider."""

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str,
        resource: str | None = None,
        scope: str | None = None,
        refresh_buffer_seconds: float = 30.0,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.resource = resource
        self.scope = scope
        self.refresh_buffer_seconds = refresh_buffer_seconds
        self.timeout = timeout
        self._http_client = http_client
        self._lock = asyncio.Lock()
        self._access_token: str | None = None
        self._expires_at: float = 0.0

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        async with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._access_token is not None
                and now < (self._expires_at - self.refresh_buffer_seconds)
            ):
                return self._access_token

            data: dict[str, str] = {"grant_type": "client_credentials"}
            if self.resource:
                data["resource"] = self.resource
            if self.scope:
                data["scope"] = self.scope

            url = f"{self.issuer}/oidc/token"
            if self._http_client is not None:
                resp = await self._http_client.post(url, data=data, auth=(self.client_id, self.client_secret))
            else:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(url, data=data, auth=(self.client_id, self.client_secret))

            if resp.status_code >= 400:
                body = _safe_json(resp)
                raise KlavoApiError(
                    body.get("error_description") or body.get("error") or f"M2M token error ({resp.status_code})",
                    status_code=resp.status_code,
                    error=str(body.get("error", "")),
                    payload=body,
                )

            payload = resp.json()
            token = str(payload["access_token"])
            expires_in = float(payload.get("expires_in", 3600))
            self._access_token = token
            self._expires_at = time.monotonic() + expires_in
            return token


def _safe_json(resp: httpx.Response) -> dict[str, Any]:
    try:
        parsed = resp.json()
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}

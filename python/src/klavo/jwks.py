"""JWKS discovery and TTL-cached key provider with 60s unknown-kid cooldown."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt

from .types import KlavoInvalidTokenError

DEFAULT_JWKS_TTL_SECONDS = 300.0
UNKNOWN_KID_COOLDOWN_SECONDS = 60.0


def _validate_url(url: str, *, label: str, allow_insecure_http: bool) -> str:
    cleaned = (url or "").strip()
    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.netloc:
        raise KlavoInvalidTokenError(f"Invalid {label} URL: {url!r}")
    if parsed.username or parsed.password:
        raise KlavoInvalidTokenError(f"{label} URL must not include userinfo credentials.")
    if parsed.scheme != "https" and not (allow_insecure_http and parsed.scheme == "http"):
        raise KlavoInvalidTokenError(
            f"{label} URL must use HTTPS (pass allow_insecure_http=True for local development)."
        )
    return cleaned


def _origin(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    return (parsed.scheme.lower(), parsed.netloc.lower())


def _index_jwks(payload: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    """Index RSA (RS256) and EC P-256 (ES256) signing keys as ``{kid: (expected_alg, key)}``."""
    keys: dict[str, tuple[str, Any]] = {}
    if not isinstance(payload, dict):
        raise KlavoInvalidTokenError("JWKS payload must be a JSON object.")
    raw_keys = payload.get("keys", [])
    if not isinstance(raw_keys, list):
        raise KlavoInvalidTokenError("JWKS 'keys' field must be a list.")
    for jwk in raw_keys:
        if not isinstance(jwk, dict):
            continue
        if jwk.get("use") == "enc" or (jwk.get("use") and jwk.get("use") != "sig"):
            continue
        kid = jwk.get("kid")
        if not kid:
            continue
        kty = jwk.get("kty")
        declared_alg = jwk.get("alg")
        try:
            if kty == "RSA":
                if declared_alg and declared_alg != "RS256":
                    continue
                keys[str(kid)] = ("RS256", jwt.algorithms.RSAAlgorithm.from_jwk(jwk))
            elif kty == "EC" and jwk.get("crv") == "P-256":
                if declared_alg and declared_alg != "ES256":
                    continue
                keys[str(kid)] = ("ES256", jwt.algorithms.ECAlgorithm.from_jwk(jwk))
        except Exception as exc:
            raise KlavoInvalidTokenError(f"Malformed JWK for kid '{kid}': {exc}") from exc
    return keys


class JWKSCache:
    """Thread-safe synchronous JWKS cache with split read/refresh locks and unknown-kid cooldown."""

    def __init__(
        self,
        issuer: str,
        *,
        jwks_uri: str | None = None,
        ttl_seconds: float = DEFAULT_JWKS_TTL_SECONDS,
        unknown_kid_cooldown_seconds: float = UNKNOWN_KID_COOLDOWN_SECONDS,
        timeout: float = 5.0,
        allow_insecure_http: bool = False,
        http_client: httpx.Client | None = None,
        static_jwks: dict[str, Any] | None = None,
    ) -> None:
        self.allow_insecure_http = allow_insecure_http
        self.issuer = _validate_url(issuer, label="issuer", allow_insecure_http=allow_insecure_http).rstrip("/")
        self._explicit_jwks_uri = (
            _validate_url(jwks_uri, label="jwks_uri", allow_insecure_http=allow_insecure_http)
            if jwks_uri
            else None
        )
        self.jwks_uri = self._explicit_jwks_uri
        self.ttl_seconds = ttl_seconds
        self.unknown_kid_cooldown_seconds = unknown_kid_cooldown_seconds
        self.timeout = timeout
        self._http_client = http_client
        self._owns_client = False
        self._state_lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._keys: dict[str, tuple[str, Any]] = _index_jwks(static_jwks) if static_jwks is not None else {}
        self._fetched_at: float = time.monotonic() if static_jwks is not None else 0.0
        self._last_forced_refresh: float = 0.0
        self._static = static_jwks is not None
        self.fetch_count: int = 0

    def close(self) -> None:
        with self._refresh_lock:
            with self._state_lock:
                client = self._http_client if self._owns_client else None
                self._http_client = None if self._owns_client else self._http_client
                self._owns_client = False
            if client is not None:
                client.close()

    def __enter__(self) -> JWKSCache:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _get_json(self, client: httpx.Client, url: str) -> dict[str, Any]:
        try:
            resp = client.get(url, follow_redirects=False)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise KlavoInvalidTokenError(f"Failed fetching JWKS metadata from '{url}': {exc}") from exc
        if not isinstance(data, dict):
            raise KlavoInvalidTokenError(f"Expected JSON object from '{url}'.")
        return data

    def _discover_jwks_uri(self, client: httpx.Client, *, force_rediscover: bool = False) -> str:
        if self._explicit_jwks_uri:
            return self._explicit_jwks_uri
        if self.jwks_uri and not force_rediscover:
            return self.jwks_uri
        disc = self._get_json(client, f"{self.issuer}/.well-known/openid-configuration")
        uri = disc.get("jwks_uri")
        if not uri or not isinstance(uri, str):
            raise KlavoInvalidTokenError("Discovery document is missing jwks_uri.")
        safe_uri = _validate_url(uri, label="discovered jwks_uri", allow_insecure_http=self.allow_insecure_http)
        if _origin(safe_uri) != _origin(self.issuer):
            raise KlavoInvalidTokenError("Discovered jwks_uri origin does not match issuer origin.")
        self.jwks_uri = safe_uri
        return safe_uri

    def _get_or_create_client(self) -> httpx.Client:
        with self._state_lock:
            if self._http_client is None:
                self._http_client = httpx.Client(timeout=self.timeout, follow_redirects=False)
                self._owns_client = True
            return self._http_client

    def _fetch_keys(self, *, force_rediscover: bool = False) -> dict[str, tuple[str, Any]]:
        self.fetch_count += 1
        client = self._get_or_create_client()
        uri = self._discover_jwks_uri(client, force_rediscover=force_rediscover)
        return _index_jwks(self._get_json(client, uri))

    def get_key(self, kid: str) -> tuple[str, Any]:
        now = time.monotonic()
        with self._state_lock:
            expired = not self._static and (not self._keys or (now - self._fetched_at) >= self.ttl_seconds)
            if not expired and kid in self._keys:
                return self._keys[kid]

        if self._static:
            raise KlavoInvalidTokenError(f"Unknown signing key id '{kid}'.")

        with self._refresh_lock:
            now = time.monotonic()
            with self._state_lock:
                expired = not self._keys or (now - self._fetched_at) >= self.ttl_seconds
                if not expired and kid in self._keys:
                    return self._keys[kid]
                can_force = (now - self._last_forced_refresh) >= self.unknown_kid_cooldown_seconds

            if expired:
                fresh = self._fetch_keys(force_rediscover=True)
                fetched_at = time.monotonic()
                with self._state_lock:
                    self._keys = fresh
                    self._fetched_at = fetched_at
                    self._last_forced_refresh = fetched_at
                    if kid in self._keys:
                        return self._keys[kid]
                raise KlavoInvalidTokenError(f"Unknown signing key id '{kid}'.")

            if can_force:
                with self._state_lock:
                    self._last_forced_refresh = time.monotonic()
                fresh = self._fetch_keys(force_rediscover=True)
                with self._state_lock:
                    self._keys = fresh
                    self._fetched_at = time.monotonic()
                    if kid in self._keys:
                        return self._keys[kid]

        raise KlavoInvalidTokenError(f"Unknown signing key id '{kid}'.")


class AsyncJWKSCache:
    """Async JWKS cache serialized by ``asyncio.Lock`` with unknown-kid cooldown semantics."""

    def __init__(
        self,
        issuer: str,
        *,
        jwks_uri: str | None = None,
        ttl_seconds: float = DEFAULT_JWKS_TTL_SECONDS,
        unknown_kid_cooldown_seconds: float = UNKNOWN_KID_COOLDOWN_SECONDS,
        timeout: float = 5.0,
        allow_insecure_http: bool = False,
        http_client: httpx.AsyncClient | None = None,
        static_jwks: dict[str, Any] | None = None,
    ) -> None:
        self.allow_insecure_http = allow_insecure_http
        self.issuer = _validate_url(issuer, label="issuer", allow_insecure_http=allow_insecure_http).rstrip("/")
        self._explicit_jwks_uri = (
            _validate_url(jwks_uri, label="jwks_uri", allow_insecure_http=allow_insecure_http)
            if jwks_uri
            else None
        )
        self.jwks_uri = self._explicit_jwks_uri
        self.ttl_seconds = ttl_seconds
        self.unknown_kid_cooldown_seconds = unknown_kid_cooldown_seconds
        self.timeout = timeout
        self._http_client = http_client
        self._owns_client = False
        self._lock: asyncio.Lock | None = None
        self._lock_loop: asyncio.AbstractEventLoop | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None
        self._keys: dict[str, tuple[str, Any]] = _index_jwks(static_jwks) if static_jwks is not None else {}
        self._fetched_at: float = time.monotonic() if static_jwks is not None else 0.0
        self._last_forced_refresh: float = 0.0
        self._static = static_jwks is not None
        self.fetch_count: int = 0

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    async def aclose(self) -> None:
        client = self._http_client if self._owns_client else None
        if self._owns_client:
            self._http_client = None
            self._owns_client = False
            self._client_loop = None
        if client is not None:
            try:
                await client.aclose()
            except RuntimeError:
                pass

    async def _get_or_create_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._http_client is not None and not self._owns_client:
            return self._http_client
        if self._http_client is not None and self._client_loop is loop:
            return self._http_client
        stale = self._http_client if self._owns_client else None
        self._http_client = httpx.AsyncClient(timeout=self.timeout, follow_redirects=False)
        self._owns_client = True
        self._client_loop = loop
        if stale is not None:
            try:
                await stale.aclose()
            except RuntimeError:
                pass
        return self._http_client

    async def __aenter__(self) -> AsyncJWKSCache:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _get_json(self, client: httpx.AsyncClient, url: str) -> dict[str, Any]:
        try:
            resp = await client.get(url, follow_redirects=False)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise KlavoInvalidTokenError(f"Failed fetching JWKS metadata from '{url}': {exc}") from exc
        if not isinstance(data, dict):
            raise KlavoInvalidTokenError(f"Expected JSON object from '{url}'.")
        return data

    async def _discover_jwks_uri(self, client: httpx.AsyncClient, *, force_rediscover: bool = False) -> str:
        if self._explicit_jwks_uri:
            return self._explicit_jwks_uri
        if self.jwks_uri and not force_rediscover:
            return self.jwks_uri
        disc = await self._get_json(client, f"{self.issuer}/.well-known/openid-configuration")
        uri = disc.get("jwks_uri")
        if not uri or not isinstance(uri, str):
            raise KlavoInvalidTokenError("Discovery document is missing jwks_uri.")
        safe_uri = _validate_url(uri, label="discovered jwks_uri", allow_insecure_http=self.allow_insecure_http)
        if _origin(safe_uri) != _origin(self.issuer):
            raise KlavoInvalidTokenError("Discovered jwks_uri origin does not match issuer origin.")
        self.jwks_uri = safe_uri
        return safe_uri

    async def _fetch_keys(self, *, force_rediscover: bool = False) -> dict[str, tuple[str, Any]]:
        self.fetch_count += 1
        client = await self._get_or_create_client()
        uri = await self._discover_jwks_uri(client, force_rediscover=force_rediscover)
        return _index_jwks(await self._get_json(client, uri))

    async def get_key(self, kid: str) -> tuple[str, Any]:
        now = time.monotonic()
        expired = not self._static and (not self._keys or (now - self._fetched_at) >= self.ttl_seconds)
        if not expired and kid in self._keys:
            return self._keys[kid]

        if self._static:
            raise KlavoInvalidTokenError(f"Unknown signing key id '{kid}'.")

        async with self._get_lock():
            now = time.monotonic()
            expired = not self._keys or (now - self._fetched_at) >= self.ttl_seconds
            if not expired and kid in self._keys:
                return self._keys[kid]

            if expired:
                self._keys = await self._fetch_keys(force_rediscover=True)
                fetched_at = time.monotonic()
                self._fetched_at = fetched_at
                self._last_forced_refresh = fetched_at
                if kid in self._keys:
                    return self._keys[kid]
                raise KlavoInvalidTokenError(f"Unknown signing key id '{kid}'.")

            now = time.monotonic()
            if (now - self._last_forced_refresh) >= self.unknown_kid_cooldown_seconds:
                self._last_forced_refresh = now
                self._keys = await self._fetch_keys(force_rediscover=True)
                self._fetched_at = time.monotonic()
                if kid in self._keys:
                    return self._keys[kid]

        raise KlavoInvalidTokenError(f"Unknown signing key id '{kid}'.")

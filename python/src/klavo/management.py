"""Headless Klavo Management REST API v1 client (Bearer klavo_mgmt_...)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from .types import KlavoApiError


def _seg(value: str, name: str = "id") -> str:
    """Validate and percent-encode a single REST path segment against traversal/injection."""
    if not isinstance(value, str) or not value or value in (".", ".."):
        raise ValueError(f"Invalid {name} path segment: {value!r}")
    if any(ch in value for ch in ("/", "\\", "?", "#", "%")) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"Invalid {name} path segment: {value!r}")
    return quote(value, safe="")


def _parse_response(resp: httpx.Response) -> dict[str, Any]:
    if resp.status_code == 204:
        return {}
    raw_text = resp.text
    if not raw_text:
        if resp.status_code >= 400:
            raise KlavoApiError(f"HTTP {resp.status_code}", status_code=resp.status_code)
        return {}
    try:
        body = resp.json()
    except ValueError:
        body = {"error": "invalid_response", "error_description": raw_text[:200]}
    if resp.status_code >= 400:
        if isinstance(body, dict):
            raise KlavoApiError(
                str(body.get("error_description") or body.get("error") or f"HTTP {resp.status_code}"),
                status_code=resp.status_code,
                error=str(body.get("error", "")),
                payload=body,
            )
        raise KlavoApiError(f"HTTP {resp.status_code}", status_code=resp.status_code, payload=body)
    return body if isinstance(body, dict) else {"data": body}


class _ResourceNamespace:
    def __init__(self, client: KlavoManagementClient, prefix: str) -> None:
        self._client = client
        self._prefix = prefix

    def list(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._client._request("GET", f"{self._prefix}/", params=params)

    def get(self, item_id: str) -> dict[str, Any]:
        return self._client._request("GET", f"{self._prefix}/{_seg(item_id)}/")

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._client._request("POST", f"{self._prefix}/", json=payload)

    def update(self, item_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._client._request("PATCH", f"{self._prefix}/{_seg(item_id)}/", json=payload)

    def delete(self, item_id: str) -> dict[str, Any]:
        return self._client._request("DELETE", f"{self._prefix}/{_seg(item_id)}/")


class _AgentsNamespace(_ResourceNamespace):
    def rotate_secret(self, agent_id: str) -> dict[str, Any]:
        return self._client._request("POST", f"{self._prefix}/{_seg(agent_id, 'agent_id')}/rotate-secret/")


class _KeysNamespace:
    def __init__(self, client: KlavoManagementClient) -> None:
        self._client = client

    def list(self) -> dict[str, Any]:
        return self._client._request("GET", "/api/v1/keys/")

    def create(
        self,
        *,
        algorithm: str = "RS256",
        kid: str | None = None,
        rsa_bits: int = 2048,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"algorithm": algorithm, "rsa_bits": rsa_bits}
        if kid:
            payload["kid"] = kid
        return self._client._request("POST", "/api/v1/keys/", json=payload)

    def promote(self, kid: str, *, retire_grace_seconds: int = 172800) -> dict[str, Any]:
        return self._client._request(
            "POST",
            f"/api/v1/keys/{_seg(kid, 'kid')}/promote/",
            json={"retire_grace_seconds": retire_grace_seconds},
        )

    def retire(self, kid: str, *, grace_seconds: int = 172800) -> dict[str, Any]:
        return self._client._request(
            "POST",
            f"/api/v1/keys/{_seg(kid, 'kid')}/retire/",
            json={"grace_seconds": grace_seconds},
        )

    def revoke(self, kid: str) -> dict[str, Any]:
        return self._client._request("POST", f"/api/v1/keys/{_seg(kid, 'kid')}/revoke/")


class KlavoManagementClient:
    """Synchronous client for ``/api/v1/*`` using a ``klavo_mgmt_*`` API key.

    ``clients.create`` / ``clients.update`` accept ``native_app_config`` for
    server-managed Apple Universal Links & Android App Links.
    """

    def __init__(
        self,
        *,
        issuer: str,
        api_key: str,
        console_url: str | None = None,
        timeout: float = 10.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = (console_url or issuer).rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._http_client = http_client
        self._owns_client = False

        self.clients = _ResourceNamespace(self, "/api/v1/clients")
        self.agents = _AgentsNamespace(self, "/api/v1/agents")
        self.resources = _ResourceNamespace(self, "/api/v1/resources")
        self.organizations = _ResourceNamespace(self, "/api/v1/organizations")
        self.users = _ResourceNamespace(self, "/api/v1/users")
        self.webhooks = _ResourceNamespace(self, "/api/v1/webhooks")
        self.keys = _KeysNamespace(self)
        self.vault_providers = _ResourceNamespace(self, "/api/v1/vault/providers")

    def close(self) -> None:
        if self._owns_client and self._http_client is not None:
            self._http_client.close()
            self._http_client = None
            self._owns_client = False

    def __enter__(self) -> KlavoManagementClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"}
        url = f"{self.base_url}{path}"
        if self._http_client is not None:
            resp = self._http_client.request(method, url, headers=headers, params=params, json=json)
        else:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.request(method, url, headers=headers, params=params, json=json)
        return _parse_response(resp)

    def sync_client_permissions(
        self,
        client_id: str,
        permissions: list[str | dict[str, str]],
    ) -> dict[str, Any]:
        """Replace a client's declarative ``defined_permissions`` catalog."""
        return self.clients.update(client_id, {"defined_permissions": permissions})

    def list_organization_domains(self, org_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/domains/")

    def add_organization_domain(self, org_id: str, domain: str) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/domains/", json={"domain": domain})

    def verify_organization_domain(self, org_id: str, domain_id: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/domains/{_seg(domain_id, 'domain_id')}/verify/",
        )

    def list_sso_connections(self, org_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/sso-connections/")

    def create_sso_connection(self, org_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/sso-connections/",
            json=payload,
        )

    def list_scim_directories(self, org_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/")

    def create_scim_directory(self, org_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/",
            json=payload,
        )

    def update_scim_directory(self, org_id: str, dir_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "PATCH",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/",
            json=payload,
        )

    def delete_scim_directory(self, org_id: str, dir_id: str) -> dict[str, Any]:
        return self._request(
            "DELETE",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/",
        )

    def rotate_scim_directory_token(self, org_id: str, dir_id: str, *, grace_hours: int = 24) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/rotate-token/",
            json={"grace_hours": grace_hours},
        )

    def list_scim_directory_logs(self, org_id: str, dir_id: str) -> dict[str, Any]:
        return self._request(
            "GET",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/logs/",
        )

    def verify_audit_chain(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/audit-logs/verify/")

    def list_siem_streams(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/siem-streams/")

    def create_siem_stream(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/siem-streams/", json=payload)

    def export_user_gdpr_data(self, user_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/users/{_seg(user_id, 'user_id')}/gdpr-export/")

    def erase_user_gdpr_data(self, user_id: str, confirm_email: str, reason: str = "") -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/users/{_seg(user_id, 'user_id')}/gdpr-erase/",
            json={"confirm_email": confirm_email, "reason": reason},
        )

    def get_license(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/license/")

    def activate_license(self, license_key: str) -> dict[str, Any]:
        return self._request("PUT", "/api/v1/license/", json={"license_key": license_key})

    def remove_license(self) -> dict[str, Any]:
        return self._request("DELETE", "/api/v1/license/")

    def get_billing_usage(self, *, period: str | None = None) -> dict[str, Any]:
        params = {"period": period} if period else None
        return self._request("GET", "/api/v1/billing/usage/", params=params)


class _AsyncResourceNamespace:
    def __init__(self, client: AsyncKlavoManagementClient, prefix: str) -> None:
        self._client = client
        self._prefix = prefix

    async def list(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self._client._request("GET", f"{self._prefix}/", params=params)

    async def get(self, item_id: str) -> dict[str, Any]:
        return await self._client._request("GET", f"{self._prefix}/{_seg(item_id)}/")

    async def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._client._request("POST", f"{self._prefix}/", json=payload)

    async def update(self, item_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._client._request("PATCH", f"{self._prefix}/{_seg(item_id)}/", json=payload)

    async def delete(self, item_id: str) -> dict[str, Any]:
        return await self._client._request("DELETE", f"{self._prefix}/{_seg(item_id)}/")


class _AsyncAgentsNamespace(_AsyncResourceNamespace):
    async def rotate_secret(self, agent_id: str) -> dict[str, Any]:
        return await self._client._request("POST", f"{self._prefix}/{_seg(agent_id, 'agent_id')}/rotate-secret/")


class _AsyncKeysNamespace:
    def __init__(self, client: AsyncKlavoManagementClient) -> None:
        self._client = client

    async def list(self) -> dict[str, Any]:
        return await self._client._request("GET", "/api/v1/keys/")

    async def create(
        self,
        *,
        algorithm: str = "RS256",
        kid: str | None = None,
        rsa_bits: int = 2048,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"algorithm": algorithm, "rsa_bits": rsa_bits}
        if kid:
            payload["kid"] = kid
        return await self._client._request("POST", "/api/v1/keys/", json=payload)

    async def promote(self, kid: str, *, retire_grace_seconds: int = 172800) -> dict[str, Any]:
        return await self._client._request(
            "POST",
            f"/api/v1/keys/{_seg(kid, 'kid')}/promote/",
            json={"retire_grace_seconds": retire_grace_seconds},
        )

    async def retire(self, kid: str, *, grace_seconds: int = 172800) -> dict[str, Any]:
        return await self._client._request(
            "POST",
            f"/api/v1/keys/{_seg(kid, 'kid')}/retire/",
            json={"grace_seconds": grace_seconds},
        )

    async def revoke(self, kid: str) -> dict[str, Any]:
        return await self._client._request("POST", f"/api/v1/keys/{_seg(kid, 'kid')}/revoke/")


class AsyncKlavoManagementClient:
    """Async client for ``/api/v1/*`` using a ``klavo_mgmt_*`` API key."""

    def __init__(
        self,
        *,
        issuer: str,
        api_key: str,
        console_url: str | None = None,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = (console_url or issuer).rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._http_client = http_client
        self._owns_client = False

        self.clients = _AsyncResourceNamespace(self, "/api/v1/clients")
        self.agents = _AsyncAgentsNamespace(self, "/api/v1/agents")
        self.resources = _AsyncResourceNamespace(self, "/api/v1/resources")
        self.organizations = _AsyncResourceNamespace(self, "/api/v1/organizations")
        self.users = _AsyncResourceNamespace(self, "/api/v1/users")
        self.webhooks = _AsyncResourceNamespace(self, "/api/v1/webhooks")
        self.keys = _AsyncKeysNamespace(self)
        self.vault_providers = _AsyncResourceNamespace(self, "/api/v1/vault/providers")

    async def aclose(self) -> None:
        if self._owns_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None
            self._owns_client = False

    async def __aenter__(self) -> AsyncKlavoManagementClient:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"}
        url = f"{self.base_url}{path}"
        if self._http_client is not None:
            resp = await self._http_client.request(method, url, headers=headers, params=params, json=json)
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.request(method, url, headers=headers, params=params, json=json)
        return _parse_response(resp)

    async def sync_client_permissions(
        self,
        client_id: str,
        permissions: list[str | dict[str, str]],
    ) -> dict[str, Any]:
        return await self.clients.update(client_id, {"defined_permissions": permissions})

    async def list_organization_domains(self, org_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/domains/")

    async def add_organization_domain(self, org_id: str, domain: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/domains/",
            json={"domain": domain},
        )

    async def verify_organization_domain(self, org_id: str, domain_id: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/domains/{_seg(domain_id, 'domain_id')}/verify/",
        )

    async def list_sso_connections(self, org_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/sso-connections/")

    async def create_sso_connection(self, org_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/sso-connections/",
            json=payload,
        )

    async def list_scim_directories(self, org_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/")

    async def create_scim_directory(self, org_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/",
            json=payload,
        )

    async def update_scim_directory(self, org_id: str, dir_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._request(
            "PATCH",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/",
            json=payload,
        )

    async def delete_scim_directory(self, org_id: str, dir_id: str) -> dict[str, Any]:
        return await self._request(
            "DELETE",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/",
        )

    async def rotate_scim_directory_token(self, org_id: str, dir_id: str, *, grace_hours: int = 24) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/rotate-token/",
            json={"grace_hours": grace_hours},
        )

    async def list_scim_directory_logs(self, org_id: str, dir_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/api/v1/organizations/{_seg(org_id, 'org_id')}/scim-directories/{_seg(dir_id, 'dir_id')}/logs/",
        )

    async def verify_audit_chain(self) -> dict[str, Any]:
        return await self._request("GET", "/api/v1/audit-logs/verify/")

    async def list_siem_streams(self) -> dict[str, Any]:
        return await self._request("GET", "/api/v1/siem-streams/")

    async def create_siem_stream(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", "/api/v1/siem-streams/", json=payload)

    async def export_user_gdpr_data(self, user_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/api/v1/users/{_seg(user_id, 'user_id')}/gdpr-export/")

    async def erase_user_gdpr_data(self, user_id: str, confirm_email: str, reason: str = "") -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/users/{_seg(user_id, 'user_id')}/gdpr-erase/",
            json={"confirm_email": confirm_email, "reason": reason},
        )

    async def get_license(self) -> dict[str, Any]:
        return await self._request("GET", "/api/v1/license/")

    async def activate_license(self, license_key: str) -> dict[str, Any]:
        return await self._request("PUT", "/api/v1/license/", json={"license_key": license_key})

    async def remove_license(self) -> dict[str, Any]:
        return await self._request("DELETE", "/api/v1/license/")

    async def get_billing_usage(self, *, period: str | None = None) -> dict[str, Any]:
        params = {"period": period} if period else None
        return await self._request("GET", "/api/v1/billing/usage/", params=params)

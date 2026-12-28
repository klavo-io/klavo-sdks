"""RFC 8693 single-hop AgentWorkload token exchange client (klavo_agent_*)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import httpx

from .types import KlavoApiError

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
API_KEY_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:api_key"


def _parse_token_response(resp: httpx.Response) -> dict[str, Any]:
    try:
        body = resp.json()
    except Exception:
        body = {"error": "invalid_response", "error_description": resp.text}
    if resp.status_code >= 400:
        raise KlavoApiError(
            str(body.get("error_description") or body.get("error") or f"HTTP {resp.status_code}"),
            status_code=resp.status_code,
            error=str(body.get("error", "")),
            payload=body,
        )
    return body if isinstance(body, dict) else {"data": body}


def _build_exchange_form(
    *,
    subject_token: str,
    agent_secret: str,
    resource: str | None = None,
    scopes: str | Sequence[str] | None = None,
) -> dict[str, str]:
    data = {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": subject_token,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "actor_token": agent_secret,
        "actor_token_type": API_KEY_TOKEN_TYPE,
    }
    if resource:
        data["resource"] = resource
    if scopes:
        data["scope"] = scopes if isinstance(scopes, str) else " ".join(scopes)
    return data


class KlavoAgentClient:
    """Synchronous RFC 8693 delegated token-exchange client using ``klavo_agent_*``."""

    def __init__(
        self,
        *,
        issuer: str,
        agent_secret: str,
        console_url: str | None = None,
        default_resource: str | None = None,
        timeout: float = 10.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not agent_secret or not agent_secret.startswith("klavo_agent_"):
            raise ValueError("agent_secret must be a valid klavo_agent_* workload credential.")
        self.issuer = issuer.rstrip("/")
        self.console_url = (console_url or issuer).rstrip("/")
        self.agent_secret = agent_secret
        self.default_resource = default_resource
        self.timeout = timeout
        self._http_client = http_client

    def exchange_token(
        self,
        subject_token: str,
        *,
        resource: str | None = None,
        scopes: str | Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Exchange a user access token for an attenuated single-hop delegated ``at+jwt``."""
        url = f"{self.issuer}/oidc/token"
        form = _build_exchange_form(
            subject_token=subject_token,
            agent_secret=self.agent_secret,
            resource=resource or self.default_resource,
            scopes=scopes,
        )
        if self._http_client is not None:
            resp = self._http_client.post(url, data=form)
        else:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, data=form)
        return _parse_token_response(resp)

    def get_tool_token(
        self,
        subject_token: str,
        provider: str,
        *,
        scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Exchange a user ``subject_token`` for an outbound OAuth tool token from the Vault."""
        url = f"{self.console_url}/api/v1/vault/tokens/"
        payload: dict[str, Any] = {
            "subject_token": subject_token,
            "provider": provider,
        }
        if scopes is not None:
            payload["scopes"] = list(scopes)
        headers = {"Authorization": f"Bearer {self.agent_secret}", "Accept": "application/json"}
        if self._http_client is not None:
            resp = self._http_client.post(url, json=payload, headers=headers)
        else:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=payload, headers=headers)
        return _parse_token_response(resp)


class AsyncKlavoAgentClient:
    """Asynchronous RFC 8693 delegated token-exchange client using ``klavo_agent_*``."""

    def __init__(
        self,
        *,
        issuer: str,
        agent_secret: str,
        console_url: str | None = None,
        default_resource: str | None = None,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not agent_secret or not agent_secret.startswith("klavo_agent_"):
            raise ValueError("agent_secret must be a valid klavo_agent_* workload credential.")
        self.issuer = issuer.rstrip("/")
        self.console_url = (console_url or issuer).rstrip("/")
        self.agent_secret = agent_secret
        self.default_resource = default_resource
        self.timeout = timeout
        self._http_client = http_client

    async def exchange_token(
        self,
        subject_token: str,
        *,
        resource: str | None = None,
        scopes: str | Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Exchange a user access token for an attenuated single-hop delegated ``at+jwt``."""
        url = f"{self.issuer}/oidc/token"
        form = _build_exchange_form(
            subject_token=subject_token,
            agent_secret=self.agent_secret,
            resource=resource or self.default_resource,
            scopes=scopes,
        )
        if self._http_client is not None:
            resp = await self._http_client.post(url, data=form)
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, data=form)
        return _parse_token_response(resp)

    async def get_tool_token(
        self,
        subject_token: str,
        provider: str,
        *,
        scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Async exchange of a user ``subject_token`` for an outbound OAuth tool token."""
        url = f"{self.console_url}/api/v1/vault/tokens/"
        payload: dict[str, Any] = {
            "subject_token": subject_token,
            "provider": provider,
        }
        if scopes is not None:
            payload["scopes"] = list(scopes)
        headers = {"Authorization": f"Bearer {self.agent_secret}", "Accept": "application/json"}
        if self._http_client is not None:
            resp = await self._http_client.post(url, json=payload, headers=headers)
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, json=payload, headers=headers)
        return _parse_token_response(resp)

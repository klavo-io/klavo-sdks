"""Hosted Account Security & Workspace Portal URL builders for Klavo Python SDK."""

from __future__ import annotations

from urllib.parse import quote, urlencode


def _normalize_issuer(issuer: str) -> str:
    cleaned = (issuer or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("issuer cannot be empty.")
    return cleaned


def _append_portal_query(base: str, *, client_id: str | None = None, return_to: str | None = None) -> str:
    params: dict[str, str] = {}
    if client_id:
        params["client_id"] = client_id
    if return_to:
        params["return_to"] = return_to
    return f"{base}?{urlencode(params)}" if params else base


def build_account_portal_url(
    issuer: str,
    *,
    client_id: str | None = None,
    return_to: str | None = None,
) -> str:
    """Build the hosted ``/flows/account/`` URL with optional branding ``client_id`` and ``return_to``."""
    base = f"{_normalize_issuer(issuer)}/flows/account/"
    return _append_portal_query(base, client_id=client_id, return_to=return_to)


def build_org_portal_url(
    issuer: str,
    *,
    org_slug: str | None = None,
    client_id: str | None = None,
    return_to: str | None = None,
) -> str:
    """Build the hosted ``/flows/org/`` (or ``/flows/org/<slug>/``) URL."""
    root = _normalize_issuer(issuer)
    if org_slug is not None:
        slug = org_slug.strip()
        if not slug or "/" in slug or "\\" in slug or slug in (".", ".."):
            raise ValueError(f"Invalid organization slug: {org_slug!r}")
        base = f"{root}/flows/org/{quote(slug, safe='')}/"
    else:
        base = f"{root}/flows/org/"
    return _append_portal_query(base, client_id=client_id, return_to=return_to)

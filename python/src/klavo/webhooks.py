"""Replay-protected X-Klavo-Signature webhook verification helper."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Mapping
from typing import Any

from .types import KlavoWebhookError

EVENT_DIRECTORY_USER_PROVISIONED = "directory.user.provisioned"
EVENT_DIRECTORY_USER_UPDATED = "directory.user.updated"
EVENT_DIRECTORY_USER_DEPROVISIONED = "directory.user.deprovisioned"
EVENT_DIRECTORY_GROUP_SYNCED = "directory.group.synced"
EVENT_DIRECTORY_GROUP_DELETED = "directory.group.deleted"
EVENT_USER_GDPR_ERASED = "user.gdpr_erased"


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def verify_webhook(
    payload: bytes | str,
    headers: Mapping[str, str],
    secret: str,
    *,
    tolerance_seconds: int = 300,
    now_timestamp: int | None = None,
) -> dict[str, Any]:
    """Verify ``X-Klavo-Signature`` (``t=<ts>,v1=<hmac_sha256>``) and return decoded JSON.

    Computes ``HMAC-SHA256(secret, f"{t}.{raw_body}")`` using ``hmac.compare_digest``,
    supports multiple ``v1=`` signatures for secret rotation, and rejects timestamps
    outside ``tolerance_seconds`` (default 300s).
    """
    if not secret:
        raise KlavoWebhookError("Webhook signing secret is required.")

    sig_header = _get_header_ci(headers, "X-Klavo-Signature")
    if not sig_header:
        raise KlavoWebhookError("Missing X-Klavo-Signature header.")

    raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    try:
        raw_str = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KlavoWebhookError(f"Webhook body is not valid UTF-8: {exc}") from exc

    ts_raw = ""
    v1_sigs: list[str] = []
    for segment in sig_header.split(","):
        if "=" not in segment:
            continue
        k, v = segment.split("=", 1)
        key = k.strip()
        val = v.strip()
        if key == "t":
            ts_raw = val
        elif key == "v1" and val:
            v1_sigs.append(val)

    if not ts_raw or not ts_raw.isascii() or not ts_raw.isdigit() or not v1_sigs:
        raise KlavoWebhookError("Malformed X-Klavo-Signature header; expected t=<ts>,v1=<hex>.")

    ts = int(ts_raw)
    current = int(time.time()) if now_timestamp is None else int(now_timestamp)
    if abs(current - ts) > tolerance_seconds:
        raise KlavoWebhookError("Webhook timestamp is outside the allowed replay tolerance window.")

    signed_payload = f"{ts_raw}.".encode("ascii") + raw_bytes
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, cand) for cand in v1_sigs):
        raise KlavoWebhookError("Invalid X-Klavo-Signature digest.")

    try:
        decoded = json.loads(raw_str)
    except json.JSONDecodeError as exc:
        raise KlavoWebhookError(f"Webhook body is not valid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise KlavoWebhookError("Webhook JSON payload must be an object.")
    return decoded

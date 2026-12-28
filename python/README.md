# Klavo Python SDK (`klavo-io`)

Official Python SDK for [Klavo](https://klavo.io) — Managed Cloud Identity, RBAC & Agentic Auth.

> PyPI distribution name: **`klavo-io`** · Python import path: **`import klavo`**

## Install

```bash
pip install klavo-io
# Optional framework extras:
pip install "klavo-io[fastapi]"
pip install "klavo-io[django]"
```

## Quick Start

### FastAPI (`at+jwt` + RBAC)

```python
from fastapi import Depends, FastAPI
from klavo import KlavoPrincipal
from klavo.fastapi import KlavoAuth

app = FastAPI()
auth = KlavoAuth(
    issuer="https://auth.klavo.io",
    audience="https://api.example.com/v1",
)

@app.get("/invoices")
def list_invoices(principal: KlavoPrincipal = Depends(auth.require(permissions=["invoices:read"]))):
    return {"org": principal.org_slug, "sub": principal.sub}
```

### Django REST Framework

```python
from klavo.django import KlavoJWTAuthentication, RequireKlavoPermissions
```

### Webhook Signature Verification

```python
from klavo.webhooks import verify_webhook

event = verify_webhook(raw_body, request.headers, secret="whsec_...")
```

## Security Guarantees

- Strict `RS256` / `ES256` algorithm enforcement and JOSE header `typ == "at+jwt"` check (blocks `id_token` confusion attacks).
- Mandatory `audience` (`aud`) validation and HTTPS-only issuer / JWKS discovery (`allow_insecure_http=False` default).
- Thread- and asyncio-safe JWKS TTL caching (default `300s`) with a `60s` cooldown on unknown-`kid` refetches to guard against DoS amplification.
- Replay-protected `X-Klavo-Signature` (`t=<ts>,v1=<hmac>`) verification with multi-`v1=` rotation support, constant-time `hmac.compare_digest`, and `300s` default tolerance.

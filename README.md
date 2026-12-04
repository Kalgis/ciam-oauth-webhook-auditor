# CIAM OAuth2 / JWT, Webhook HMAC & GDPR Consent Auditor

[![CIAM Auditor CI](https://github.com/Kalgis/ciam-oauth-webhook-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/Kalgis/ciam-oauth-webhook-auditor/actions/workflows/ci.yml)

Lightweight security & compliance diagnostic toolkit modeled on **SAP Customer Data Cloud (Gigya) / OIDC** integration patterns.

## Architecture

```mermaid
flowchart LR
    A["CIAM Events Fixture<br/>(JWTs, Webhook, Consents)"] --> B["JWT / OIDC Claims Decoder<br/>(iss, sub, aud, exp, iat)"]
    A --> C["Webhook HMAC-SHA256 Verifier<br/>(Constant-Time Digest Check)"]
    A --> D["GDPR Consent Auditor<br/>(ToS, Version Parity, Timestamp)"]
    B --> E["ciam_audit_report.json"]
    C --> E
    D --> E
```

## Components
- **`auditor.py`** — Zero-external-runtime-dependency Python module (`base64`, `hmac`, `hashlib`, `json`) implementing `decode_jwt_claims`, `verify_webhook_hmac`, and `audit_consents`.
- **`data/sample_ciam_events.json`** — 100% synthetic CIAM test fixture (valid + expired/incomplete JWTs, signed webhook payload, and GDPR consent records).
- **`tests/test_auditor.py` & `.github/workflows/ci.yml`** — Automated `pytest` suite running on GitHub Actions CI.

## Quick Start

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe auditor.py
.venv\Scripts\python.exe -m pytest -v
```

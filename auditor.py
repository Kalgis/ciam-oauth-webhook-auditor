"""CIAM OAuth2/JWT, Webhook HMAC-SHA256 & GDPR Consent Auditor.

Designed around enterprise SAP CDC (Gigya) / OIDC identity integration patterns.

Run locally with:
    ..\\integration-ai-validator\\.venv\\Scripts\\python.exe auditor.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).parent
DATA_PATH = BASE_DIR / "data" / "sample_ciam_events.json"
OUTPUT_DIR = BASE_DIR / "output"

REQUIRED_OIDC_CLAIMS = ("iss", "sub", "aud", "exp", "iat")


def _b64url_decode(segment: str) -> bytes:
    """Decode a base64url-encoded JWT segment with padding restoration."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt_claims(token: str, now_ts: int | None = None) -> dict[str, Any]:
    """Decode JWT header & payload and validate required OIDC claims and expiration."""
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return {
            "valid": False,
            "flags": ["MALFORMED_JWT"],
            "missing_claims": list(REQUIRED_OIDC_CLAIMS),
            "header": {},
            "claims": {},
        }

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return {
            "valid": False,
            "flags": ["INVALID_BASE64_OR_JSON"],
            "missing_claims": list(REQUIRED_OIDC_CLAIMS),
            "header": {},
            "claims": {},
        }

    if not isinstance(header, dict) or not isinstance(claims, dict):
        return {
            "valid": False,
            "flags": ["INVALID_JWT_STRUCTURE"],
            "missing_claims": list(REQUIRED_OIDC_CLAIMS),
            "header": {},
            "claims": {},
        }

    flags: list[str] = []
    missing_claims = [c for c in REQUIRED_OIDC_CLAIMS if c not in claims or claims[c] in (None, "")]
    if missing_claims:
        flags.append("MISSING_CLAIMS")

    current_ts = int(now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp())
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and exp <= current_ts:
        flags.append("EXPIRED")

    return {
        "valid": len(flags) == 0,
        "flags": flags,
        "missing_claims": missing_claims,
        "header": header,
        "claims": claims,
    }


def verify_webhook_hmac(raw_payload: bytes, secret: str, signature_hex: str) -> bool:
    """Verify webhook HMAC-SHA256 signature using constant-time comparison."""
    expected = hmac.new(secret.encode("utf-8"), raw_payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), signature_hex.strip().lower())


def audit_consents(records: list[dict[str, Any]], expected_version: str = "v2.1") -> dict[str, Any]:
    """Audit GDPR consent records for mandatory ToS, version parity, and opt-in timestamps."""
    findings: list[dict[str, Any]] = []
    compliant_count = 0

    for rec in records:
        uid = rec.get("uid", "UNKNOWN")
        violations: list[str] = []

        if rec.get("tos_accepted") is not True:
            violations.append("MISSING_TOS_CONSENT")

        if rec.get("consent_version") != expected_version:
            violations.append("OUTDATED_CONSENT_VERSION")

        if rec.get("marketing_opt_in") is True and not str(rec.get("updated_at") or "").strip():
            violations.append("OPT_IN_WITHOUT_TIMESTAMP")

        if violations:
            findings.append({"uid": uid, "violations": violations})
        else:
            compliant_count += 1

    total = len(records)
    rate = round((compliant_count / total) * 100, 2) if total else 0.0
    status = "COMPLIANT" if not findings else "NON_COMPLIANT"

    return {
        "total_records": total,
        "compliant_records": compliant_count,
        "non_compliant_records": len(findings),
        "compliance_rate_pct": rate,
        "status": status,
        "findings": findings,
    }


def run_audit(data_path: Path = DATA_PATH) -> dict[str, Any]:
    """Run all three CIAM audits on the given JSON fixture."""
    payload = json.loads(data_path.read_text(encoding="utf-8"))

    jwt_results = [
        {"label": item["label"], **decode_jwt_claims(item["token"])}
        for item in payload["tokens"]
    ]

    webhook = payload["webhook"]
    webhook_ok = verify_webhook_hmac(
        webhook["raw_payload"].encode("utf-8"),
        webhook["secret"],
        webhook["signature_hex"],
    )

    consent_report = audit_consents(payload["consents"])

    return {
        "jwt_audits": jwt_results,
        "webhook_hmac_valid": webhook_ok,
        "consent_audit": consent_report,
    }


def main() -> None:
    report = run_audit()
    OUTPUT_DIR.mkdir(exist_ok=True)
    out_path = OUTPUT_DIR / "ciam_audit_report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    valid_jwts = sum(1 for j in report["jwt_audits"] if j["valid"])
    ca = report["consent_audit"]
    print(
        f"CIAM Audit Complete: JWT valid={valid_jwts}/{len(report['jwt_audits'])} | "
        f"Webhook HMAC={'VALID' if report['webhook_hmac_valid'] else 'INVALID'} | "
        f"GDPR Consents={ca['compliant_records']}/{ca['total_records']} ({ca['compliance_rate_pct']}%, {ca['status']})"
    )
    print(f"Report saved to: {out_path}")


if __name__ == "__main__":
    main()

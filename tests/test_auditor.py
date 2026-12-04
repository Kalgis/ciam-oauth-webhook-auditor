"""Unit tests for CIAM OAuth2/JWT, HMAC-SHA256 webhook, and GDPR consent auditing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from auditor import (  # noqa: E402
    audit_consents,
    decode_jwt_claims,
    run_audit,
    verify_webhook_hmac,
)


def _make_jwt(payload: dict) -> str:
    def _enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = {"alg": "HS256", "typ": "JWT"}
    return f"{_enc(header)}.{_enc(payload)}.test_sig"


def test_decode_jwt_claims_valid_token() -> None:
    token = _make_jwt({
        "iss": "https://accounts.example.com",
        "sub": "usr-100",
        "aud": "portal-app",
        "iat": 1767225600,
        "exp": 1924905600,
    })
    res = decode_jwt_claims(token, now_ts=1767300000)
    assert res["valid"] is True
    assert res["flags"] == []
    assert res["missing_claims"] == []
    assert res["claims"]["sub"] == "usr-100"


def test_decode_jwt_claims_expired_and_missing_aud() -> None:
    token = _make_jwt({
        "iss": "https://accounts.example.com",
        "sub": "usr-404",
        "iat": 1704067200,
        "exp": 1704153600,
    })
    res = decode_jwt_claims(token, now_ts=1767300000)
    assert res["valid"] is False
    assert "EXPIRED" in res["flags"]
    assert "MISSING_CLAIMS" in res["flags"]
    assert res["missing_claims"] == ["aud"]


def test_decode_jwt_claims_malformed_token() -> None:
    res = decode_jwt_claims("not-a-jwt")
    assert res["valid"] is False
    assert res["flags"] == ["MALFORMED_JWT"]


def test_verify_webhook_hmac_valid_and_tampered() -> None:
    raw = b'{"event":"account.updated","uid":"usr-901"}'
    secret = "demo-webhook-secret-2026"
    good_sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()

    assert verify_webhook_hmac(raw, secret, good_sig) is True
    assert verify_webhook_hmac(b'{"event":"account.deleted","uid":"usr-901"}', secret, good_sig) is False
    assert verify_webhook_hmac(raw, "wrong-secret", good_sig) is False


def test_audit_consents_flags_gdpr_violations() -> None:
    records = [
        {"uid": "u1", "tos_accepted": True, "consent_version": "v2.1", "marketing_opt_in": True, "updated_at": "2026-12-01T10:00:00Z"},
        {"uid": "u2", "tos_accepted": False, "consent_version": "v1.0", "marketing_opt_in": False, "updated_at": "2026-12-01T10:00:00Z"},
        {"uid": "u3", "tos_accepted": True, "consent_version": "v2.1", "marketing_opt_in": True, "updated_at": ""},
    ]
    report = audit_consents(records)
    assert report["status"] == "NON_COMPLIANT"
    assert report["compliant_records"] == 1
    assert report["non_compliant_records"] == 2
    by_uid = {f["uid"]: f["violations"] for f in report["findings"]}
    assert set(by_uid["u2"]) == {"MISSING_TOS_CONSENT", "OUTDATED_CONSENT_VERSION"}
    assert by_uid["u3"] == ["OPT_IN_WITHOUT_TIMESTAMP"]


def test_run_audit_fixture_end_to_end() -> None:
    report = run_audit()
    assert report["webhook_hmac_valid"] is True
    assert len(report["jwt_audits"]) == 2
    assert report["jwt_audits"][0]["valid"] is True
    assert report["jwt_audits"][1]["valid"] is False
    assert report["consent_audit"]["compliant_records"] == 3
    assert report["consent_audit"]["non_compliant_records"] == 2

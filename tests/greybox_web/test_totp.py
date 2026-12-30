"""TOTP helper, challenge detection and redaction unit tests."""
from __future__ import annotations

import json
import uuid

from src.greybox_web import redaction
from src.greybox_web.netguard import ExchangeData, HttpResponse
from src.greybox_web.supervisor import _exchange_row
from src.greybox_web.tools.auth import _json_totp_challenge, _totp_challenge
from scripts.generate_totp import generate_totp


def _resp(body: str, content_type: str = "application/json") -> HttpResponse:
    return HttpResponse(url="http://target.test/", status=200,
                        headers=[("content-type", content_type)],
                        body=body.encode(), truncated=False, exchange_id=1,
                        exchange_ids=[1], elapsed_ms=1,
                        hops=["http://target.test/"])


def test_generate_totp_rfc_vector():
    assert generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                         timestamp=59) == "287082"


def test_json_challenge_scanner_ignores_final_and_error_answers():
    assert not _json_totp_challenge(_resp('{"mfa_enabled": true}'))
    assert not _json_totp_challenge(
        _resp('{"access_token": "tok", "two_factor_enabled": true}'))
    assert not _json_totp_challenge(_resp('{"error": "invalid_totp"}'))
    assert _json_totp_challenge(_resp('{"mfa_required": true}'))
    assert _json_totp_challenge(_resp('{"status": "totp_required"}'))


def test_html_challenge_scanner_ignores_unrelated_code_form():
    redeem = ('<form action="/redeem"><input name="code">'
              '<button>Redeem</button></form>')
    assert _totp_challenge(_resp(redeem, "text/html"),
                           "http://target.test/") is None
    challenge = ('<p>Enter your one-time code</p><form action="/totp">'
                 '<input name="code"><button>Verify</button></form>')
    assert _totp_challenge(_resp(challenge, "text/html"),
                           "http://target.test/")["field"] == "code"
    configured = '<form action="/verify"><input name="verificationCode"></form>'
    assert _totp_challenge(_resp(configured, "text/html"),
                           "http://target.test/",
                           "verificationCode")["field"] == "verificationCode"


def test_totp_codes_are_redacted_in_recorded_requests():
    for field in ("otp", "totp", "code", "pin", "totp_code",
                  "verification_code", "one_time_code", "security_code"):
        form = redaction.body(f"{field}=123456",
                              "application/x-www-form-urlencoded")
        assert "123456" not in (form or ""), field
        doc = redaction.body(json.dumps({field: "123456", "q": "ok"}),
                             "application/json")
        assert "123456" not in (doc or "") and '"ok"' in (doc or ""), field


def test_exchange_row_redacts_codes_using_the_request_content_type():
    for content_type, body in (
        ("application/json",
         json.dumps({"email": "mira@totp.test", "totp": "482913"})),
        ("application/x-www-form-urlencoded",
         "user=mira&verification_code=482913"),
    ):
        ex = ExchangeData(method="POST", url="http://target.test/login",
                          tool="auth.login",
                          request_headers=[("Content-Type", content_type)],
                          request_body=body)
        row = _exchange_row(uuid.uuid4(), ex)
        assert "482913" not in (row.request_body or "")

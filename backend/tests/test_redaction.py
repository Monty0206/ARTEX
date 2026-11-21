"""Deterministic redaction tests (Phase 5, Level 3)."""
from __future__ import annotations

from artex.evidence.redaction import (
    MASK,
    capture_and_redact,
    redact_body,
    redact_headers,
    redact_string,
    redact_url,
)


def test_header_denylist_masked_benign_preserved():
    out = redact_headers({"Authorization": "Bearer abc.def.ghi", "Accept": "application/json"})
    assert out["Authorization"] == MASK
    assert out["Accept"] == "application/json"


def test_cookie_and_apikey_headers_masked():
    out = redact_headers({"Cookie": "session=xyz", "X-API-Key": "secret123"})
    assert out["Cookie"] == MASK and out["X-API-Key"] == MASK


def test_body_key_denylist_nested_masked():
    body = {"user": "alice", "password": "hunter2", "nested": {"token": "t0k3n", "ok": "keep"}}
    out = redact_body(body)
    assert out["password"] == MASK
    assert out["nested"]["token"] == MASK
    assert out["user"] == "alice" and out["nested"]["ok"] == "keep"


def test_pattern_jwt_aws_email_masked():
    s = "jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4 key AKIAIOSFODNN7EXAMPLE mail a@b.com"
    out = redact_string(s)
    assert "eyJhbGci" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "a@b.com" not in out
    assert MASK in out


def test_credit_card_luhn_valid_masked_invalid_preserved():
    assert redact_string("card 4111111111111111 here") != "card 4111111111111111 here"
    # invalid Luhn (last digit changed) is not treated as a PAN
    assert "4111111111111112" in redact_string("card 4111111111111112 here")


def test_url_query_token_masked_benign_kept():
    out = redact_url("https://x.example.com/cb?access_token=SECRET&page=2")
    assert "SECRET" not in out and "page=2" in out


def test_capture_and_redact_integrity_and_no_secret_leak():
    req = {"method": "POST", "url": "https://api.example.com/login",
           "headers": {"Authorization": "Bearer topsecret"},
           "body": {"username": "alice", "password": "hunter2"}}
    resp = {"status": 200, "headers": {"Set-Cookie": "sid=abc"},
            "body": {"token": "eyJhbGciOiJ.payload.sig", "ok": True}}
    payload = capture_and_redact(req, resp)

    blob = str(payload)
    for secret in ("topsecret", "hunter2", "sid=abc", "eyJhbGciOiJ.payload.sig"):
        assert secret not in blob
    assert payload["redacted"] is True
    assert len(payload["original_sha256"]) == 64
    assert payload["redactions"]            # recorded what was masked
    assert payload["request"]["body"]["username"] == "alice"  # benign preserved


def test_binary_body_metadata_only():
    payload = capture_and_redact(
        {"method": "GET", "url": "https://x.example.com/f", "body": b"\x00\x01binary"},
        {"status": 200, "body": b"\xff\xfe", "content_type": "application/octet-stream"},
    )
    assert payload["request"].get("body_omitted") is True
    assert "body" not in payload["response"]


def test_redaction_is_deterministic():
    req = {"headers": {"Authorization": "Bearer x"}, "body": {"password": "p"}}
    resp = {"status": 200}
    a = capture_and_redact(req, resp)
    b = capture_and_redact(req, resp)
    assert a == b

"""Exhaustive tests for the deterministic authorization/scope core."""
from __future__ import annotations

import datetime as dt

import pytest

from artex.authorization import (
    Action,
    AuthorizationRecord,
    ScopeEntry,
    authorize,
    in_scope,
    parse_intensity,
    scope_hash,
)

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)


def _auth(intensity="validated", status="authorized", expires=None):
    return AuthorizationRecord(
        approved_by="owner@example.com",
        approved_at=NOW,
        intensity=intensity,
        expires_at=expires,
        status=status,
    )


DOMAIN_SCOPE = [ScopeEntry("domain", "example.com")]
CIDR_SCOPE = [ScopeEntry("cidr", "10.0.0.0/24")]
IP_SCOPE = [ScopeEntry("ip", "203.0.113.5")]


# ---- scope matching -------------------------------------------------------

@pytest.mark.parametrize(
    "target,expected",
    [
        ("example.com", True),
        ("https://example.com/login", True),
        ("api.example.com", True),
        ("deep.sub.example.com", True),
        ("example.com:8443", True),
        ("notexample.com", False),
        ("example.com.evil.com", False),
        ("evilexample.com", False),
    ],
)
def test_domain_scope(target, expected):
    assert (in_scope(target, DOMAIN_SCOPE) is not None) is expected


@pytest.mark.parametrize(
    "target,expected",
    [("10.0.0.1", True), ("10.0.0.255", True), ("10.0.1.1", False), ("192.168.0.1", False)],
)
def test_cidr_scope(target, expected):
    assert (in_scope(target, CIDR_SCOPE) is not None) is expected


def test_ip_scope_exact():
    assert in_scope("203.0.113.5", IP_SCOPE) is not None
    assert in_scope("203.0.113.6", IP_SCOPE) is None


# ---- authorize() gate -----------------------------------------------------

def test_allows_in_scope_within_intensity():
    d = authorize(Action("probe", "api.example.com", "safe"), _auth(), DOMAIN_SCOPE, now=NOW)
    assert d.allowed and d.matched_scope.value == "example.com"


def test_denies_out_of_scope():
    d = authorize(Action("probe", "evil.com", "safe"), _auth(), DOMAIN_SCOPE, now=NOW)
    assert not d.allowed and "not in the authorized scope" in d.reason


def test_denies_without_authorization():
    d = authorize(Action("probe", "example.com"), None, DOMAIN_SCOPE, now=NOW)
    assert not d.allowed and "no authorization" in d.reason


def test_denies_expired_authorization():
    past = dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)
    d = authorize(Action("probe", "example.com"), _auth(expires=past), DOMAIN_SCOPE, now=NOW)
    assert not d.allowed and "expired" in d.reason


def test_denies_intensity_escalation():
    d = authorize(
        Action("probe", "example.com", "validated"), _auth(intensity="safe"), DOMAIN_SCOPE, now=NOW
    )
    assert not d.allowed and "exceeds authorized" in d.reason


def test_denies_mutating_action_always():
    d = authorize(
        Action("delete", "example.com", "validated", mutating=True), _auth(), DOMAIN_SCOPE, now=NOW
    )
    assert not d.allowed and "mutating" in d.reason


def test_forbidden_intensity_never_parses():
    with pytest.raises(ValueError):
        parse_intensity("exploit")
    d = authorize(Action("x", "example.com", "exploit"), _auth(), DOMAIN_SCOPE, now=NOW)
    assert not d.allowed


def test_denies_inactive_status():
    d = authorize(Action("probe", "example.com"), _auth(status="draft"), DOMAIN_SCOPE, now=NOW)
    assert not d.allowed and "not active" in d.reason


def test_scope_hash_is_order_independent():
    a = [ScopeEntry("domain", "a.com"), ScopeEntry("ip", "1.1.1.1")]
    b = [ScopeEntry("ip", "1.1.1.1"), ScopeEntry("domain", "a.com")]
    assert scope_hash(a) == scope_hash(b)

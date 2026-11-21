"""Phase 5 — operator authentication + secured endpoint regression tests.

Covers: unauthenticated privileged calls, client operator_id/approval spoofing,
another identity, AI/engine (no-session) access, expired/revoked sessions,
tampering with approval records, valid operator actions, and that the gate's
controlled-write + production-read-only protections still hold end-to-end.
"""
from __future__ import annotations

import datetime as dt
import hashlib

import pytest

from artex.auth.service import create_account, ensure_operator
from artex.db import SessionLocal
from artex.models import OperatorSession


def _seed_accounts():
    s = SessionLocal()
    try:
        # idempotent-ish: unique usernames per test run via try/except
        op = ensure_operator(s, "operator", "op-pass-123")
        intruder = s.query(type(op)).filter_by(username="intruder").one_or_none()
        if intruder is None:
            intruder = create_account(s, "intruder", "x-pass-123", is_operator=False)
        return op.id, intruder.id
    finally:
        s.close()


def _login(client, username, password):
    r = client.post("/operator/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _new_assessment(client, name="opauth"):
    r = client.post("/assessments", json={
        "name": name, "targets": [{"kind": "domain", "value": "example.com"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize",
                json={"approved_by": "owner@example.com", "intensity": "validated"})
    return aid


# ---- authentication basics ------------------------------------------------

def test_login_success_and_me(client):
    _seed_accounts()
    h = _login(client, "operator", "op-pass-123")
    r = client.get("/operator/me", headers=h)
    assert r.status_code == 200 and r.json()["is_operator"] is True


def test_login_wrong_password_rejected(client):
    _seed_accounts()
    r = client.post("/operator/login", json={"username": "operator", "password": "nope"})
    assert r.status_code == 401


# ---- unauthenticated privileged calls (fail closed) -----------------------

def test_unauthenticated_environment_create_and_approve_rejected(client):
    _seed_accounts()
    aid = _new_assessment(client)
    r1 = client.post(f"/assessments/{aid}/test-environments",
                     json={"name": "e", "classification": "non_production",
                           "isolated": True, "scope_targets": ["example.com"]})
    assert r1.status_code == 401
    r2 = client.post("/test-environments/anything/approve")
    assert r2.status_code == 401


def test_unauthenticated_controlled_write_grant_rejected(client):
    _seed_accounts()
    aid = _new_assessment(client)
    r = client.post(f"/assessments/{aid}/controlled-writes/grant",
                    json={"write_quota": 5, "test_accounts": ["ACCT_A"]})
    assert r.status_code == 401


def test_ai_engine_without_session_cannot_invoke_operator_ops(client):
    # An engine/worker holds no session token; a random/forged bearer is rejected.
    _seed_accounts()
    aid = _new_assessment(client)
    r = client.post(f"/assessments/{aid}/controlled-writes/confirm", json={},
                    headers={"Authorization": "Bearer forged-token"})
    assert r.status_code == 401


# ---- another identity / privilege ----------------------------------------

def test_non_operator_identity_cannot_approve(client):
    _seed_accounts()
    aid = _new_assessment(client)
    h = _login(client, "intruder", "x-pass-123")
    r = client.post(f"/assessments/{aid}/test-environments",
                    json={"name": "e", "classification": "non_production",
                          "isolated": True, "scope_targets": ["example.com"]},
                    headers=h)
    assert r.status_code == 403  # authenticated but not the operator


# ---- spoofing / tampering with approval & operator fields -----------------

def test_client_cannot_supply_operator_id_or_approval_fields(client):
    _seed_accounts()
    aid = _new_assessment(client)
    h = _login(client, "operator", "op-pass-123")
    # extra fields (operator_id / approved_by / approved) are rejected (422).
    r1 = client.post(f"/assessments/{aid}/test-environments",
                     json={"name": "e", "classification": "non_production",
                           "isolated": True, "scope_targets": ["example.com"],
                           "approved": True, "approved_by": "attacker"}, headers=h)
    assert r1.status_code == 422
    r2 = client.post(f"/assessments/{aid}/controlled-writes/grant",
                     json={"write_quota": 5, "test_accounts": ["ACCT_A"],
                           "operator_id": "attacker", "granted_by": "attacker"}, headers=h)
    assert r2.status_code == 422


def test_approved_by_is_server_derived_not_client(client):
    op_id, _ = _seed_accounts()
    aid = _new_assessment(client)
    h = _login(client, "operator", "op-pass-123")
    env = client.post(f"/assessments/{aid}/test-environments",
                      json={"name": "e", "classification": "non_production",
                            "isolated": True, "scope_targets": ["example.com"]},
                      headers=h).json()
    r = client.post(f"/test-environments/{env['id']}/approve", headers=h)
    assert r.status_code == 200 and r.json()["approved_by"] == op_id  # == authenticated operator


# ---- expired / revoked sessions ------------------------------------------

def test_revoked_session_rejected(client):
    _seed_accounts()
    h = _login(client, "operator", "op-pass-123")
    client.post("/operator/logout", headers=h)  # revokes the session
    r = client.get("/operator/me", headers=h)
    assert r.status_code == 401


def test_expired_session_rejected(client):
    op_id, _ = _seed_accounts()
    raw = "expired-token-xyz"
    s = SessionLocal()
    try:
        s.add(OperatorSession(
            token_hash=hashlib.sha256(raw.encode()).hexdigest(), operator_id=op_id,
            expires_at=dt.datetime(2000, 1, 1, tzinfo=dt.timezone.utc)))
        s.commit()
    finally:
        s.close()
    r = client.get("/operator/me", headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 401


# ---- valid end-to-end operator setup enabling a controlled write ----------

def test_full_operator_setup_enables_controlled_write(client):
    from artex.engines.validation.service import ControlledWriteService
    from artex.authorization import Action
    from tests.test_controlled_validation import _FakeExecutor

    op_id, _ = _seed_accounts()
    aid = _new_assessment(client, name="e2e")
    h = _login(client, "operator", "op-pass-123")

    env = client.post(f"/assessments/{aid}/test-environments",
                      json={"name": "staging", "classification": "non_production",
                            "isolated": True, "scope_targets": ["example.com"]},
                      headers=h).json()
    client.post(f"/test-environments/{env['id']}/approve", headers=h)
    res = client.post(f"/assessments/{aid}/test-resources",
                      json={"environment_id": env["id"],
                            "identifier": "https://example.com/orders/test1",
                            "scope_target": "example.com"}, headers=h).json()
    client.post(f"/assessments/{aid}/controlled-writes/grant",
                json={"write_quota": 5, "test_accounts": ["ACCT_A"]}, headers=h)
    client.post(f"/assessments/{aid}/controlled-writes/confirm", json={}, headers=h)

    # Now a controlled write (via the engine-facing service) is authorized.
    s = SessionLocal()
    try:
        svc = ControlledWriteService(s, executor=_FakeExecutor())
        action = Action("update test order", "https://example.com/orders/test1",
                        intensity="validated", mutating=True, test_resource_id=res["id"],
                        operation="update", credential_ref="ACCT_A", reversible=True)
        result = svc.attempt_write(assessment_id=aid, action=action, engine="engineD")
        assert result.decision.allowed, result.decision.reason
    finally:
        s.close()


def test_production_environment_still_read_only_end_to_end(client):
    from artex.engines.validation.service import ControlledWriteService
    from artex.authorization import Action
    from tests.test_controlled_validation import _FakeExecutor

    _seed_accounts()
    aid = _new_assessment(client, name="prod-e2e")
    h = _login(client, "operator", "op-pass-123")
    env = client.post(f"/assessments/{aid}/test-environments",
                      json={"name": "prod", "classification": "production",
                            "isolated": True, "scope_targets": ["example.com"]},
                      headers=h).json()
    client.post(f"/test-environments/{env['id']}/approve", headers=h)
    res = client.post(f"/assessments/{aid}/test-resources",
                      json={"environment_id": env["id"],
                            "identifier": "https://example.com/orders/test1",
                            "scope_target": "example.com"}, headers=h).json()
    client.post(f"/assessments/{aid}/controlled-writes/grant",
                json={"write_quota": 5, "test_accounts": ["ACCT_A"]}, headers=h)
    client.post(f"/assessments/{aid}/controlled-writes/confirm", json={}, headers=h)

    s = SessionLocal()
    try:
        svc = ControlledWriteService(s, executor=_FakeExecutor())
        action = Action("update", "https://example.com/orders/test1", intensity="validated",
                        mutating=True, test_resource_id=res["id"], operation="update",
                        credential_ref="ACCT_A", reversible=True)
        result = svc.attempt_write(assessment_id=aid, action=action)
        assert not result.decision.allowed and "production" in result.decision.reason
    finally:
        s.close()


def test_privileged_actions_write_audit_events(client):
    from artex.db import SessionLocal
    from artex.models import AuditEvent

    _seed_accounts()
    aid = _new_assessment(client, name="audit")
    h = _login(client, "operator", "op-pass-123")
    client.post(f"/assessments/{aid}/test-environments",
                json={"name": "e", "classification": "non_production",
                      "isolated": True, "scope_targets": ["example.com"]}, headers=h)
    s = SessionLocal()
    try:
        events = s.query(AuditEvent).filter_by(assessment_id=aid).all()
        actions = {e.action for e in events}
        assert "create_test_environment" in actions
        assert all(e.actor.startswith("operator:") for e in events if e.action == "create_test_environment")
    finally:
        s.close()

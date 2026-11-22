"""Phase 7 Stage E/F — autonomous orchestrator tests (fixtures only).

These prove the WORKFLOW and its operator-approval gate; they are not evidence of
any real-world vulnerability (origin='fixture').
"""
from __future__ import annotations

import datetime as dt

import pytest

from artex.db import SessionLocal
from artex.engines.accesscontrol.verifier import (
    AccessControlVerifier,
    Persona,
    SyntheticHttpBackend,
)
from artex.engines.discovery import SyntheticProbeBackend
from artex.engines.orchestrator import AssessmentOrchestrator
from artex.models import Assessment, AssessmentStatus, Authorization, Target, TargetKind

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)

VULN_APP = """\
from fastapi import APIRouter, Depends
router = APIRouter()
def get_current_user(): ...

@router.get("/orders/{order_id}")
def get_order(order_id: str, user=Depends(get_current_user)):
    return db.get(Order, order_id)

@router.get("/admin/users")
def list_users(user=Depends(get_current_user)):
    return db.query(User).all()

@router.post("/profile")
def update_profile(data: dict):
    return User(**data)
"""


@pytest.fixture
def src(tmp_path):
    (tmp_path / "app.py").write_text(VULN_APP)
    return str(tmp_path)


def _assessment(session, *, authorized=True):
    a = Assessment(name="orch", status=AssessmentStatus.authorized if authorized
                   else AssessmentStatus.draft)
    a.targets.append(Target(kind=TargetKind.domain, value="example.com"))
    if authorized:
        a.authorization = Authorization(approved_by="owner", intensity="validated",
                                        scope_hash="h", operator_id="op-1")
    session.add(a); session.commit()
    return a.id


def _vuln_verifier():
    return AccessControlVerifier(SyntheticHttpBackend(
        lambda m, u, t: (200, {"Content-Type": "application/json"},
                         {"id": "A1", "password": "hunter2"})))


def test_unauthorized_assessment_blocks_everything(src):
    s = SessionLocal()
    try:
        aid = _assessment(s, authorized=False)
        run = AssessmentOrchestrator(s, now=NOW).run(aid, source_root=src)
        assert run.authorized is False
        assert any(st["step"] == "verify_scope_permissions" and st["status"] == "blocked"
                   for st in run.steps)
        assert run.performed_validations == []
    finally:
        s.close()


def test_workflow_without_approval_proposes_but_does_not_validate(src):
    s = SessionLocal()
    try:
        aid = _assessment(s)
        run = AssessmentOrchestrator(s, now=NOW).run(aid, source_root=src, origin="fixture")
        assert run.authorized is True
        assert run.prioritized and run.proposed_validations      # weaknesses + proposals
        assert run.performed_validations == []                   # nothing executed
        assert any(st["step"] == "operator_approval" and st["status"] == "pending"
                   for st in run.steps)
        # report marks everything as fixture
        assert run.report["summary"]["by_origin"].get("fixture", 0) >= 1
        assert run.report["summary"]["has_real_target_findings"] is False
    finally:
        s.close()


def test_approval_requires_operator_identity(src):
    s = SessionLocal()
    try:
        aid = _assessment(s)
        # approve_validation True but NO operator id => still not validated
        run = AssessmentOrchestrator(s, now=NOW).run(
            aid, source_root=src, approve_validation=True, operator_id=None,
            verifier=_vuln_verifier(), base_url="https://example.com")
        assert run.performed_validations == []
        assert any(st["step"] == "operator_approval" and st["status"] == "pending"
                   for st in run.steps)
    finally:
        s.close()


def test_approved_validation_runs_and_confirms(src):
    s = SessionLocal()
    try:
        aid = _assessment(s)
        run = AssessmentOrchestrator(s, now=NOW).run(
            aid, source_root=src, origin="fixture",
            approve_validation=True, operator_id="op-1",
            verifier=_vuln_verifier(), base_url="https://example.com",
            personas={"attacker": Persona("user_b", "user_b-tok"),
                      "owner": Persona("user_a", "user_a-tok")},
            path_values={"order_id": "A1", "user_id": "A1"})
        assert run.performed_validations
        assert any(p.get("unauthorized_access") for p in run.performed_validations)
        # at least one finding is now runtime-confirmed in the report
        assert run.report["summary"]["by_class"]["runtime_unauthorized_confirmed"] >= 1
        # every performed validation is correlated to a finding + run id + operator
        for p in run.performed_validations:
            assert p.get("validation_run_id") and p.get("operator_id") == "op-1"
    finally:
        s.close()


def test_discovery_integration_runs_through_phase2_gate(src):
    s = SessionLocal()
    try:
        aid = _assessment(s)
        zone = {"hosts": {"example.com": {"addresses": ["93.184.216.34"], "ports": [443],
                                          "http": {"status": 200, "headers": {"Server": "nginx"}},
                                          "tls": {"protocol": "TLSv1.3", "cipher": "x",
                                                  "issuer": "CA", "subject": "example.com",
                                                  "not_after": "2030"}}}}
        run = AssessmentOrchestrator(s, now=NOW).run(
            aid, source_root=src, discovery_backend=SyntheticProbeBackend(zone))
        disc = next(st for st in run.steps if st["step"] == "discover_assets")
        assert disc["status"] == "ok" and disc["detail"]["stats"]["allowed"] > 0
    finally:
        s.close()


def test_orchestrate_api_requires_operator(client, src):
    from tests.test_operator_auth import _seed_accounts, _login
    _seed_accounts()
    r = client.post("/assessments", json={"name": "orch-api",
                    "targets": [{"kind": "domain", "value": "example.com"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize",
                json={"approved_by": "owner@example.com", "intensity": "validated"})
    # unauthenticated -> 401
    assert client.post(f"/assessments/{aid}/orchestrate",
                       json={"source_root": src}).status_code == 401
    h = _login(client, "operator", "op-pass-123")
    resp = client.post(f"/assessments/{aid}/orchestrate",
                       json={"source_root": src, "origin": "fixture"}, headers=h)
    assert resp.status_code == 200
    body = resp.json()
    assert body["authorized"] is True and body["proposed_validations"]
    assert body["summary"]["by_origin"].get("fixture", 0) >= 1
    assert any(st["step"] == "operator_approval" for st in body["steps"])


def test_origin_real_target_label_propagates(src):
    s = SessionLocal()
    try:
        aid = _assessment(s)
        run = AssessmentOrchestrator(s, now=NOW).run(aid, source_root=src, origin="real_target")
        assert run.report["summary"]["has_real_target_findings"] is True
        assert run.report["summary"]["by_origin"].get("real_target", 0) >= 1
    finally:
        s.close()

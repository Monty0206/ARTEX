"""Phase 6 — runtime access-control verification (personas), redaction of
evidence, confidence upgrade, before/after demonstration, and proof that
controlled writes still flow through the Phase 5 gate (no bypass)."""
from __future__ import annotations

import datetime as dt

from artex.engines.accesscontrol.engine import AccessControlEngine
from artex.engines.accesscontrol.verifier import (
    AccessControlVerifier,
    HttpWriteExecutor,
    Persona,
    SyntheticHttpBackend,
)
from artex.db import SessionLocal
from artex.models import Assessment, AssessmentStatus, Finding, Severity, Confidence


# A synthetic target that is VULNERABLE: it returns 200 to everyone.
def _vulnerable_responder(method, url, token):
    if "secret" in url:
        return 200, {"Content-Type": "application/json"}, {"id": "x", "password": "hunter2"}
    return 200, {"Content-Type": "application/json"}, {"id": "obj-A1", "owner": "user_a"}


# A synthetic target that is FIXED: denies unauthorized personas.
def _fixed_responder(method, url, token):
    if token is None:
        return 401, {}, {"detail": "unauthorized"}
    if "admin" in url and token != "admin-tok":
        return 403, {}, {"detail": "forbidden"}
    if "/orders/" in url and token not in ("user_a-tok", "admin-tok"):
        return 403, {}, {"detail": "forbidden"}
    return 200, {"Content-Type": "application/json"}, {"id": "obj-A1"}


USER_A = Persona("user_a", "user_a-tok")
USER_B = Persona("user_b", "user_b-tok")
ADMIN = Persona("admin", "admin-tok", role="admin")


def test_runtime_personas_detect_unauthorized_access():
    v = AccessControlVerifier(SyntheticHttpBackend(_vulnerable_responder))
    assert v.no_auth("GET", "https://t/orders/A1").unauthorized_access is True
    assert v.cross_user_bola("GET", "https://t/orders/A1", USER_B).unauthorized_access is True
    assert v.ordinary_to_admin_bfla("GET", "https://t/admin/users", USER_B).unauthorized_access is True
    exp = v.excessive_exposure("GET", "https://t/users/A1/secret", USER_A, ["password"])
    assert exp.unauthorized_access is True


def test_runtime_evidence_is_redacted():
    v = AccessControlVerifier(SyntheticHttpBackend(_vulnerable_responder))
    r = v.excessive_exposure("GET", "https://t/users/A1/secret", USER_A, ["password"])
    blob = str(r.evidence)
    assert "hunter2" not in blob                 # sensitive value redacted
    assert "user_a-tok" not in blob              # bearer token redacted
    assert r.evidence["redacted"] is True and len(r.evidence["original_sha256"]) == 64


def test_fixed_target_denies_and_legitimate_still_works():
    v = AccessControlVerifier(SyntheticHttpBackend(_fixed_responder))
    assert v.no_auth("GET", "https://t/orders/A1").unauthorized_access is False
    assert v.cross_user_bola("GET", "https://t/orders/A1", USER_B).unauthorized_access is False
    assert v.ordinary_to_admin_bfla("GET", "https://t/admin/users", USER_B).unauthorized_access is False
    # legitimate owner still succeeds
    legit = v.legitimate("GET", "https://t/orders/A1", USER_A)
    assert legit.status == 200 and legit.unauthorized_access is False


def test_before_after_demonstration():
    before = AccessControlVerifier(SyntheticHttpBackend(_vulnerable_responder))
    after = AccessControlVerifier(SyntheticHttpBackend(_fixed_responder))
    b = before.cross_user_bola("GET", "https://t/orders/A1", USER_B)
    a = after.cross_user_bola("GET", "https://t/orders/A1", USER_B)
    legit = after.legitimate("GET", "https://t/orders/A1", USER_A)
    assert b.unauthorized_access is True          # before: unauthorized access succeeds
    assert a.unauthorized_access is False          # after: denied
    assert legit.status == 200                     # legitimate still works


def test_runtime_result_upgrades_finding_confidence():
    s = SessionLocal()
    try:
        a = Assessment(name="rt", status=AssessmentStatus.authorized)
        s.add(a); s.commit()
        f = Finding(assessment_id=a.id, engine="access_control",
                    title="[bola] GET /orders/{id}", severity=Severity.high,
                    confidence=Confidence.discovered, scope_ref="/orders/{id}")
        s.add(f); s.commit()
        v = AccessControlVerifier(SyntheticHttpBackend(_vulnerable_responder))
        result = v.cross_user_bola("GET", "https://t/orders/A1", USER_B)
        AccessControlEngine().attach_runtime_evidence(s, f.id, result,
                                                       provenance={"assessment_id": a.id})
        s.refresh(f)
        assert f.confidence == Confidence.verified   # runtime-confirmed
        assert any(e.kind == "http_exchange" and e.redacted for e in f.evidence)
    finally:
        s.close()


def test_controlled_write_demonstration_goes_through_phase5_gate():
    """An unauthorized-write demonstration must be gated: without an operator
    grant/confirmation the Phase 5 gate denies it and the target is never hit."""
    from artex.engines.validation.service import ControlledWriteService
    from artex.authorization import Action
    from artex.models import (Authorization, Target, TargetKind, TestEnvironment,
                              TestResource)

    s = SessionLocal()
    try:
        a = Assessment(name="wdemo", status=AssessmentStatus.authorized)
        a.targets.append(Target(kind=TargetKind.domain, value="example.com"))
        a.authorization = Authorization(approved_by="o", intensity="validated", scope_hash="h")
        s.add(a); s.commit()
        env = TestEnvironment(assessment_id=a.id, classification="non_production",
                              isolated=1, approved=1, approved_by="op",
                              scope_targets=["example.com"], status="active")
        s.add(env); s.flush()
        res = TestResource(assessment_id=a.id, environment_id=env.id,
                           identifier="https://example.com/orders/test1",
                           scope_target="example.com", origin="artex_created",
                           disposable=1, status="active")
        s.add(res); s.commit()

        backend = SyntheticHttpBackend(_vulnerable_responder)
        executor = HttpWriteExecutor(backend, USER_B, method="PUT")
        svc = ControlledWriteService(s, executor=executor)
        action = Action("attacker write to disposable record",
                        "https://example.com/orders/test1", intensity="validated",
                        mutating=True, test_resource_id=res.id, operation="update",
                        credential_ref="ACCT_A", reversible=True)
        result = svc.attempt_write(assessment_id=a.id, action=action)
        # No operator grant/confirmation => gate denies => target NEVER contacted.
        assert not result.decision.allowed
        assert "mutating" in result.decision.reason
        assert backend.calls == []
    finally:
        s.close()

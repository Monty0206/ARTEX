"""Phase 6 verification pass — tests for the corrections:
valid regression scaffolds, the six-class taxonomy, runtime↔finding correlation,
summary/badge agreement, before/after via verify_finding, exposure-path
inferred labelling, and the gate-guarded live-target backend."""
from __future__ import annotations

import ast
import datetime as dt

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.db import SessionLocal
from artex.engines.accesscontrol.engine import AccessControlEngine, endpoint_matches
from artex.engines.accesscontrol.report import build_report, classify
from artex.engines.accesscontrol.verifier import (
    AccessControlVerifier,
    LiveHttpBackend,
    Persona,
    ScopeRefused,
    SyntheticHttpBackend,
    VerificationResult,
)
from artex.evidence.redaction import capture_and_redact
from artex.models import Assessment, AssessmentStatus, Confidence, Finding

VULN_APP = '''\
from fastapi import APIRouter, Depends, HTTPException
router = APIRouter()
def get_current_user(): ...

@router.get("/orders/{order_id}")
def get_order(order_id: str, user=Depends(get_current_user)):
    return db.get(Order, order_id)

@router.post("/profile")
def update_profile(data: dict):
    return User(**data)

@router.get("/admin/users")
def list_users(user=Depends(get_current_user)):
    return db.query(User).all()
'''

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
USER_B = Persona("user_b", "user_b-tok")
USER_A = Persona("user_a", "user_a-tok")


@pytest.fixture
def vuln_root(tmp_path):
    (tmp_path / "app.py").write_text(VULN_APP)
    return str(tmp_path)


# ---- defect 1: regression scaffolds must be valid Python --------------------

def test_regression_scaffolds_are_valid_python(vuln_root):
    _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    checked = 0
    for f in findings:
        if f.regression_test:
            ast.parse(f.regression_test)      # raises SyntaxError if malformed
            # BOLA scaffold must reference the real path param, not {id}
            if f.weakness == "bola":
                assert "order_id=obj.id" in f.regression_test
            checked += 1
    assert checked >= 3


# ---- the six-class taxonomy (classify is the single source of truth) --------

def test_classify_covers_all_six_classes():
    assert classify("source_weakness", []) == "source_weakness"
    assert classify("potential", []) == "potential"
    assert classify("protected", []) == "protected"
    # runtime, matched, unauthorized -> confirmed
    assert classify("potential", [{"matched": True, "confirms_finding": True,
                                    "reachable": True}]) == "runtime_unauthorized_confirmed"
    # runtime, matched, reachable but not unauthorized -> runtime_reachable
    assert classify("potential", [{"matched": True, "confirms_finding": False,
                                    "reachable": True, "error": False}]) == "runtime_reachable"
    # runtime error -> inconclusive
    assert classify("potential", [{"matched": True, "confirms_finding": False,
                                    "reachable": False, "error": True}]) == "inconclusive"
    # a MISMATCHED runtime result cannot confirm
    assert classify("potential", [{"matched": False, "confirms_finding": True}]) == "potential"


def test_endpoint_matches():
    assert endpoint_matches("/orders/{order_id}", "https://t/orders/A1")
    assert endpoint_matches("/orders/{order_id}", "/orders/A1/")
    assert not endpoint_matches("/orders/{order_id}", "/other/A1")
    assert not endpoint_matches("/orders/{order_id}", "/orders/A1/extra")


# ---- source-only is never presented as runtime-confirmed -------------------

def test_source_only_never_runtime_confirmed(vuln_root):
    s = SessionLocal()
    try:
        a = Assessment(name="src", status=AssessmentStatus.authorized); s.add(a); s.commit()
        _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
        AccessControlEngine().persist(s, a.id, findings)
        rep = build_report(s, a.id)
        assert all(f["ac_class"] != "runtime_unauthorized_confirmed" for f in rep["findings"])
        # badges and summary counts agree
        total = sum(rep["summary"]["by_class"].values())
        assert total == rep["summary"]["total_findings"]
    finally:
        s.close()


# ---- runtime↔finding correlation ------------------------------------------

def _persist_bola(s, vuln_root):
    a = Assessment(name="corr", status=AssessmentStatus.authorized); s.add(a); s.commit()
    _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    AccessControlEngine().persist(s, a.id, findings)
    bola = next(f for f in s.query(Finding).filter_by(assessment_id=a.id) if "bola" in f.title)
    return a, bola


def test_mismatched_runtime_evidence_does_not_confirm(vuln_root):
    s = SessionLocal()
    try:
        a, bola = _persist_bola(s, vuln_root)
        # a runtime result for a DIFFERENT endpoint, even if 'unauthorized'
        wrong = VerificationResult(
            "bola_cross_user", "user_b", "GET", "https://t/other/1", 200, True,
            evidence=capture_and_redact({"method": "GET", "url": "https://t/other/1"}, {"status": 200}))
        AccessControlEngine().attach_runtime_evidence(s, bola.id, wrong)
        s.refresh(bola)
        assert bola.confidence != Confidence.verified      # NOT upgraded
        rep = build_report(s, a.id)
        this = next(f for f in rep["findings"] if f["id"] == bola.id)
        assert this["ac_class"] == "potential"             # stays potential
        assert this["runtime_evidence"][0]["provenance"]["matched"] is False
    finally:
        s.close()


def test_matched_unauthorized_runtime_confirms(vuln_root):
    s = SessionLocal()
    try:
        a, bola = _persist_bola(s, vuln_root)
        v = AccessControlVerifier(SyntheticHttpBackend(
            lambda m, u, t: (200, {"Content-Type": "application/json"}, {"id": "A1"})))
        result, run_id = AccessControlEngine().verify_finding(
            s, bola.id, v, scenario="bola_cross_user", persona=USER_B,
            base_url="https://t", path_values={"order_id": "A1"})
        s.refresh(bola)
        assert bola.confidence == Confidence.verified
        rep = build_report(s, a.id)
        this = next(f for f in rep["findings"] if f["id"] == bola.id)
        assert this["ac_class"] == "runtime_unauthorized_confirmed"
        prov = this["runtime_evidence"][0]["provenance"]
        assert prov["matched"] is True and prov["confirms_finding"] is True
        assert prov["finding_endpoint"] == "/orders/{order_id}" and prov["method"] == "GET"
        assert prov["validation_run_id"] == run_id and prov["finding_id"] == bola.id
    finally:
        s.close()


# ---- before / after demonstration via verify_finding -----------------------

def test_before_after_demonstration(vuln_root):
    s = SessionLocal()
    try:
        a, bola = _persist_bola(s, vuln_root)
        eng = AccessControlEngine()
        vuln_backend = AccessControlVerifier(SyntheticHttpBackend(
            lambda m, u, t: (200, {}, {"id": "A1"})))                       # before: allows
        fixed_backend = AccessControlVerifier(SyntheticHttpBackend(
            lambda m, u, t: (403, {}, {"detail": "forbidden"}) if t == "user_b-tok"
            else (200, {}, {"id": "A1"})))                                  # after: denies user_b

        before, _ = eng.verify_finding(s, bola.id, vuln_backend, scenario="bola_cross_user",
                                       persona=USER_B, base_url="https://t",
                                       path_values={"order_id": "A1"})
        after, _ = eng.verify_finding(s, bola.id, fixed_backend, scenario="bola_cross_user",
                                      persona=USER_B, base_url="https://t",
                                      path_values={"order_id": "A1"})
        legit, _ = eng.verify_finding(s, bola.id, fixed_backend, scenario="legitimate_access",
                                      persona=USER_A, base_url="https://t",
                                      path_values={"order_id": "A1"})
        assert before.unauthorized_access is True          # before: unauthorized succeeds
        assert after.unauthorized_access is False          # after: denied
        assert legit.status == 200                         # legitimate still works
    finally:
        s.close()


# ---- exposure-path inferred labelling --------------------------------------

def test_exposure_path_marks_inferred_nodes(vuln_root):
    _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    bola = next(f for f in findings if f.weakness == "bola")
    nodes = {n["kind"]: n for n in bola.exposure_path["nodes"]}
    assert nodes["service"]["evidenced"] is False          # inferred
    assert nodes["db_query"]["evidenced"] is True          # fetch observed in source


# ---- live-target backend readiness (gate-guarded, no external calls) -------

class _FakeTransport:
    def __init__(self, resp): self.resp = resp; self.calls = []
    def __call__(self, method, url, headers): self.calls.append((method, url, headers)); return self.resp


def _auth(intensity="validated", status="authorized"):
    return AuthorizationRecord(approved_by="o", approved_at=NOW, intensity=intensity, status=status)


SCOPE = [ScopeEntry("domain", "example.com")]


def test_live_backend_refuses_out_of_scope_before_any_call():
    t = _FakeTransport((200, {}, {"ok": True}))
    b = LiveHttpBackend(_auth(), SCOPE, transport=t, now=NOW)
    with pytest.raises(ScopeRefused):
        b.request("GET", "https://evil.com/x", "tok")
    assert t.calls == []                                   # no network call made


def test_live_backend_refuses_without_authorization():
    t = _FakeTransport((200, {}, {}))
    b = LiveHttpBackend(None, SCOPE, transport=t, now=NOW)
    with pytest.raises(ScopeRefused):
        b.request("GET", "https://example.com/x", "tok")
    assert t.calls == []


def test_live_backend_enforces_intensity_grant():
    t = _FakeTransport((200, {}, {}))
    b = LiveHttpBackend(_auth(intensity="safe"), SCOPE, transport=t, now=NOW)
    with pytest.raises(ScopeRefused):   # validated read exceeds a 'safe' grant
        b.request("GET", "https://example.com/x", "tok")
    assert t.calls == []


def test_live_backend_allows_in_scope_authorized():
    t = _FakeTransport((200, {"Content-Type": "application/json"}, {"ok": True}))
    b = LiveHttpBackend(_auth(), SCOPE, transport=t, now=NOW)
    status, headers, body = b.request("GET", "https://example.com/orders/A1", "tok")
    assert status == 200 and len(t.calls) == 1


def test_live_backend_resolves_env_credential_without_storing_it(monkeypatch):
    monkeypatch.setenv("ARTEX_TEST_PERSONA_TOKEN", "supersecrettoken")
    t = _FakeTransport((200, {"Content-Type": "application/json"}, {"password": "hunter2"}))
    backend = LiveHttpBackend(_auth(), SCOPE, transport=t, now=NOW)
    v = AccessControlVerifier(backend)
    persona = Persona("user_a", token_env="ARTEX_TEST_PERSONA_TOKEN")
    r = v.excessive_exposure("GET", "https://example.com/users/A1/secret", persona, ["password"])
    blob = str(r.evidence)
    assert "supersecrettoken" not in blob and "hunter2" not in blob   # creds + secret redacted
    assert r.unauthorized_access is True

"""Phase 6 — static access-control analysis, exposure paths, report + API."""
from __future__ import annotations

import pytest

from artex.engines.accesscontrol.engine import AccessControlEngine
from artex.engines.accesscontrol.report import build_report, render_html
from artex.db import SessionLocal
from artex.models import Assessment, AssessmentStatus

VULN_APP = '''\
from fastapi import APIRouter, Depends, HTTPException
router = APIRouter()

def get_current_user(): ...
def require_admin(): ...

@router.get("/public/health")
def health():
    return {"ok": True}

@router.get("/orders/{order_id}")
def get_order(order_id: str, user=Depends(get_current_user)):
    order = db.get(Order, order_id)
    return order

@router.get("/admin/users")
def list_users(user=Depends(get_current_user)):
    return db.query(User).all()

@router.post("/profile")
def update_profile(data: dict):
    obj = User(**data)
    return obj

@router.get("/users/{user_id}/secret")
def get_secret(user_id: str, user=Depends(get_current_user)):
    u = db.get(User, user_id)
    return {"password": u.password}

@router.get("/me", response_model="AccountOut")
def me(user=Depends(get_current_user)):
    rec = db.get(Account, user.id)
    if rec.owner_id != user.id:
        raise HTTPException(status_code=403)
    return {"id": rec.id}
'''


@pytest.fixture
def vuln_root(tmp_path):
    (tmp_path / "app.py").write_text(VULN_APP)
    return str(tmp_path)


def test_static_analysis_detects_access_control_weaknesses(vuln_root):
    routes, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    pairs = {(f.weakness, f.endpoint) for f in findings}

    assert ("unauthorized_write", "/profile") in pairs          # POST, no auth
    assert ("bfla", "/admin/users") in pairs                    # admin, generic auth only
    assert ("bola", "/orders/{order_id}") in pairs              # fetch-by-id, no ownership
    assert ("excessive_data_exposure", "/users/{user_id}/secret") in pairs
    # /me is protected (auth + ownership + 403 + response_model)
    assert ("protected", "/me") in pairs
    # intentionally public health endpoint is not flagged as a write/auth vuln
    assert not any(w not in ("protected",) and ep == "/public/health" for w, ep in pairs)


def test_findings_carry_exact_file_and_line(vuln_root):
    _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    bola = next(f for f in findings if f.weakness == "bola")
    assert bola.file.endswith("app.py") and bola.line > 0
    assert bola.source_evidence and all("line" in s and "snippet" in s for s in bola.source_evidence)
    assert any("get_order" in s["snippet"] or "orders" in s["snippet"] for s in bola.source_evidence)


def test_exposure_path_marks_break_point(vuln_root):
    _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    profile = next(f for f in findings if f.endpoint == "/profile")
    assert profile.exposure_path["break_point"] == "auth_middleware"
    bfla = next(f for f in findings if f.weakness == "bfla")
    assert bfla.exposure_path["break_point"] == "authz_check"
    assert "administrator" in bfla.exposure_path["explanation"].lower() or \
           "role" in bfla.exposure_path["explanation"].lower()


def test_distinguishes_source_vs_potential_vs_protected(vuln_root):
    _, findings = AccessControlEngine().analyze_source_tree(vuln_root)
    classes = {f.endpoint: f.ac_class for f in findings if f.weakness != "protected"}
    # missing auth on a write is a confirmed source weakness
    assert classes.get("/profile") == "source_weakness"
    # BOLA needs runtime validation -> potential
    bola = next(f for f in findings if f.weakness == "bola")
    assert bola.ac_class == "potential" and bola.inference_note


def test_persist_and_report_and_html(vuln_root):
    s = SessionLocal()
    try:
        a = Assessment(name="ac", status=AssessmentStatus.authorized)
        s.add(a); s.commit()
        routes, findings = AccessControlEngine().analyze_source_tree(vuln_root)
        AccessControlEngine().persist(s, a.id, findings)
        report = build_report(s, a.id)
        assert report["summary"]["vulnerabilities"] >= 4
        assert report["summary"]["protected_endpoints"] >= 1
        # explanation present on a vuln finding
        vuln = next(f for f in report["findings"] if f["ac_class"] != "protected")
        assert vuln["explanation"]["7_inference_vs_verified"]
        html = render_html(report)
        assert "Access-Control Exposure Report" in html
        assert "/admin/users" in html and "Exposure path" in html
        # no raw secret value ends up in the HTML
        assert "hunter2" not in html
    finally:
        s.close()


def test_api_analyze_requires_operator_and_reports(client, vuln_root):
    from tests.test_operator_auth import _seed_accounts, _login, _new_assessment
    _seed_accounts()
    aid = _new_assessment(client, name="ac-api")

    # unauthenticated analyze -> 401
    r = client.post(f"/assessments/{aid}/access-control/analyze",
                    json={"source_root": vuln_root})
    assert r.status_code == 401

    h = _login(client, "operator", "op-pass-123")
    r = client.post(f"/assessments/{aid}/access-control/analyze",
                    json={"source_root": vuln_root}, headers=h)
    assert r.status_code == 200 and r.json()["vulnerabilities"] >= 4

    rep = client.get(f"/assessments/{aid}/access-control/report", headers=h)
    assert rep.status_code == 200 and rep.json()["summary"]["vulnerabilities"] >= 4
    html = client.get(f"/assessments/{aid}/access-control/report.html", headers=h)
    assert html.status_code == 200 and "text/html" in html.headers["content-type"]


def test_api_rejects_extra_fields_and_bad_root(client, vuln_root):
    from tests.test_operator_auth import _seed_accounts, _login, _new_assessment
    _seed_accounts()
    aid = _new_assessment(client, name="ac-api2")
    h = _login(client, "operator", "op-pass-123")
    # extra field rejected
    r = client.post(f"/assessments/{aid}/access-control/analyze",
                    json={"source_root": vuln_root, "evil": 1}, headers=h)
    assert r.status_code == 422
    # non-directory rejected
    r2 = client.post(f"/assessments/{aid}/access-control/analyze",
                     json={"source_root": "/no/such/dir/xyz"}, headers=h)
    assert r2.status_code == 400

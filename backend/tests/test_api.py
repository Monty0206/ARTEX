"""End-to-end API tests via FastAPI TestClient (offline, SQLite)."""
from __future__ import annotations


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_assessment_lifecycle_and_scope_gate(client):
    # Create with scope.
    r = client.post(
        "/assessments",
        json={"name": "acme test", "targets": [{"kind": "domain", "value": "example.com"}]},
    )
    assert r.status_code == 201, r.text
    aid = r.json()["id"]
    assert r.json()["authorized"] is False

    # Before authorization: in-scope target is still denied (no auth record).
    r = client.post(f"/assessments/{aid}/scope-check", json={"target": "api.example.com"})
    assert r.status_code == 200 and r.json()["allowed"] is False

    # Authorize.
    r = client.post(
        f"/assessments/{aid}/authorize",
        json={"approved_by": "owner@example.com", "intensity": "safe"},
    )
    assert r.status_code == 200 and r.json()["authorized"] is True

    # In-scope now allowed.
    r = client.post(f"/assessments/{aid}/scope-check", json={"target": "api.example.com"})
    assert r.json()["allowed"] is True

    # Out-of-scope denied.
    r = client.post(f"/assessments/{aid}/scope-check", json={"target": "evil.com"})
    assert r.json()["allowed"] is False

    # Intensity escalation denied.
    r = client.post(
        f"/assessments/{aid}/scope-check",
        json={"target": "example.com", "intensity": "validated"},
    )
    assert r.json()["allowed"] is False


def test_cannot_authorize_empty_scope(client):
    r = client.post("/assessments", json={"name": "no scope", "targets": []})
    aid = r.json()["id"]
    r = client.post(
        f"/assessments/{aid}/authorize", json={"approved_by": "o", "intensity": "safe"}
    )
    assert r.status_code == 400


def test_ai_models_status(client):
    r = client.get("/ai/models")
    assert r.status_code == 200
    body = r.json()
    assert body["ai_mode"] == "offline"
    assert set(body["roles"]) == {"lead", "research", "coder", "reviewer"}
    assert "no abliterated" in body["roles"]["research"]["policy"]


def test_ai_compare_needs_evidence(client):
    r = client.post("/ai/compare", json={"hypothesis": "IDOR on /orders/{id}", "evidence": []})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "needs_evidence"
    assert "not proof" in body["note"].lower()

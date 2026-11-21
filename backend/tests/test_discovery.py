"""Phase 2 — Public Attack-Surface Discovery tests (deterministic, synthetic).

Covers: full discovery flow, confidence classification, evidence/audit recording,
scope mapping, positive + negative scope, out-of-scope rejection, no-auth denial,
rate limiting, intensity cap, ASRI integration, and the API endpoints.
"""
from __future__ import annotations

import datetime as dt

import pytest

from artex.ai.router import ModelRouter
from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.config import Settings
from artex.engines.discovery import SyntheticProbeBackend
from artex.engines.discovery.engine import DiscoveryParams, PublicSurfaceDiscoveryEngine
from artex.models import Assessment, AssessmentStatus, AuditEvent, Finding

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)


def _zone():
    return {
        "hosts": {
            "example.com": {
                "addresses": ["93.184.216.34"],
                "ports": [80, 443],
                "http": {"status": 200, "headers": {"Server": "nginx", "Content-Type": "text/html"},
                         "title": "Example", "content_length": 100, "body_prefix": "<html>"},
                "tls": {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                        "issuer": "Example CA", "subject": "example.com", "not_after": "2030-01-01"},
                "paths": {
                    "/openapi.json": {"status": 200, "content_type": "application/json",
                                      "content_length": 500, "body_prefix": "{\"openapi\":\"3\"}"},
                    "/.git/config": {"status": 200, "content_type": "text/plain",
                                     "content_length": 42, "body_prefix": "[core]"},
                    "/.env": {"status": 403},
                },
            },
            "api.example.com": {
                "addresses": ["93.184.216.34"], "ports": [443],
                "http": {"status": 200, "headers": {"Server": "gunicorn"}},
                "tls": {"protocol": "TLSv1.0", "cipher": "X", "issuer": "CA",
                        "subject": "api", "not_after": "2026"},
            },
        }
    }


def _make_assessment(session, name="disc") -> str:
    a = Assessment(name=name, status=AssessmentStatus.authorized)
    session.add(a)
    session.commit()
    return a.id


def _auth(intensity="safe"):
    return AuthorizationRecord(approved_by="owner@example.com", approved_at=NOW,
                               intensity=intensity, status="authorized")


# ---- full flow ------------------------------------------------------------

def test_full_discovery_flow(db_session):
    aid = _make_assessment(db_session)
    backend = SyntheticProbeBackend(_zone())
    engine = PublicSurfaceDiscoveryEngine(backend)
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=["api"], ports=[80, 443]),
        now=NOW,
    )
    assert job.status == "completed"
    findings = db_session.query(Finding).filter_by(job_id=job.id).all()
    titles = [f.title for f in findings]

    # hosts resolved + mapped to scope
    assert any("Resolvable public host: example.com" in t for t in titles)
    assert any("Resolvable public host: api.example.com" in t for t in titles)
    assert all(f.scope_ref == "example.com" for f in findings)

    # web fingerprint + open ports
    assert any("Open port 443" in t for t in titles)
    assert any("Web service fingerprint" in t for t in titles)
    assert any("TLS configuration" in t for t in titles)


def test_confidence_classification_confirmed_vs_suspected(db_session):
    aid = _make_assessment(db_session)
    engine = PublicSurfaceDiscoveryEngine(SyntheticProbeBackend(_zone()))
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=[], ports=[443]), now=NOW,
    )
    findings = {f.title: f for f in db_session.query(Finding).filter_by(job_id=job.id)}

    # Confirmed public exposure (2xx) -> 'exposed'
    api_doc = next(f for t, f in findings.items() if "Exposed API documentation" in t)
    assert api_doc.confidence.value == "exposed"
    sensitive = next(f for t, f in findings.items() if "Publicly exposed sensitive resource" in t)
    assert sensitive.confidence.value == "exposed" and sensitive.severity.value == "high"

    # Suspected (401/403) -> 'discovered', not 'exposed'
    suspected = next(f for t, f in findings.items()
                     if "Suspected sensitive resource" in t)
    assert suspected.confidence.value == "discovered"

    # weak TLS flagged medium
    tls = next(f for t, f in findings.items() if "TLS configuration" in t)
    assert tls.severity.value == "info"  # example.com uses TLSv1.3


def test_evidence_has_source_timestamp_hash_and_no_private_body(db_session):
    aid = _make_assessment(db_session)
    engine = PublicSurfaceDiscoveryEngine(SyntheticProbeBackend(_zone()))
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=[], ports=[443]), now=NOW,
    )
    sensitive = next(f for f in db_session.query(Finding).filter_by(job_id=job.id)
                     if "Publicly exposed sensitive resource" in f.title)
    ev = sensitive.evidence[0]
    assert ev.sha256 and len(ev.sha256) == 64        # integrity hash
    assert ev.data["source"] == "http"
    assert "observed_at" in ev.data
    # metadata only — the private body is never stored
    assert "body" not in ev.data
    assert ev.data["note"].startswith("metadata only")


def test_audit_records_every_decision(db_session):
    aid = _make_assessment(db_session)
    engine = PublicSurfaceDiscoveryEngine(SyntheticProbeBackend(_zone()))
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=["api"]), now=NOW,
    )
    audits = db_session.query(AuditEvent).filter_by(assessment_id=aid).all()
    assert len(audits) >= job.stats["allowed"]
    assert all(a.decision in ("allow", "deny") for a in audits)


# ---- negative scope / out-of-scope rejection ------------------------------

def test_out_of_scope_hosts_never_probed(db_session):
    aid = _make_assessment(db_session)
    backend = SyntheticProbeBackend(_zone())
    engine = PublicSurfaceDiscoveryEngine(backend)
    # Scope is ONLY api.example.com; parent + evil.com must be rejected.
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "api.example.com")],
        params=DiscoveryParams(subdomains=[], extra_hosts=["example.com", "evil.com"]),
        now=NOW,
    )
    probed_hosts = {t for (_, t) in backend.calls}
    assert any(h.startswith("api.example.com") for h in probed_hosts)
    # out-of-scope hosts were NEVER sent to the backend
    assert "example.com" not in [t for (p, t) in backend.calls if p == "dns"]
    assert "evil.com" not in [t for (p, t) in backend.calls if p == "dns"]
    # and the denials were audited
    denies = db_session.query(AuditEvent).filter_by(assessment_id=aid, decision="deny").all()
    denied_targets = {d.detail["target"] for d in denies}
    assert "example.com" in denied_targets and "evil.com" in denied_targets
    assert job.stats["denied"] >= 2


def test_no_authorization_denies_everything(db_session):
    aid = _make_assessment(db_session)
    backend = SyntheticProbeBackend(_zone())
    engine = PublicSurfaceDiscoveryEngine(backend)
    job = engine.run_job(
        db_session, assessment_id=aid, auth=None,
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=["api"]), now=NOW,
    )
    assert backend.calls == []           # no probe ever ran
    assert job.stats["allowed"] == 0
    assert job.stats["denied"] > 0
    assert db_session.query(Finding).filter_by(job_id=job.id).count() == 0


# ---- rate limiting + intensity cap ----------------------------------------

def test_rate_limit_stops_job(db_session):
    aid = _make_assessment(db_session)
    backend = SyntheticProbeBackend(_zone())
    engine = PublicSurfaceDiscoveryEngine(backend)
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=["api", "admin", "dev"], max_requests=2),
        now=NOW,
    )
    assert job.status == "limited"
    assert "rate limit" in job.note
    assert job.stats["probes"] <= 2
    assert len(backend.calls) <= 2


def test_intensity_cap_passive_allows_only_dns(db_session):
    aid = _make_assessment(db_session)
    backend = SyntheticProbeBackend(_zone())
    engine = PublicSurfaceDiscoveryEngine(backend)
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=[], ports=[80, 443], intensity_cap="passive"),
        now=NOW,
    )
    # Only DNS (passive) ran; port/http (safe) were capped.
    probe_kinds = {p for (p, _) in backend.calls}
    assert probe_kinds == {"dns"}
    assert job.stats["capped"] > 0
    titles = [f.title for f in db_session.query(Finding).filter_by(job_id=job.id)]
    assert any("Resolvable public host" in t for t in titles)
    assert not any("Open port" in t for t in titles)


# ---- ASRI integration (advisory only) -------------------------------------

def test_asri_integration_is_advisory_only(db_session):
    aid = _make_assessment(db_session)
    router = ModelRouter(settings=Settings(ai_mode="offline"))
    engine = PublicSurfaceDiscoveryEngine(SyntheticProbeBackend(_zone()), router=router)
    job = engine.run_job(
        db_session, assessment_id=aid, auth=_auth("safe"),
        scope=[ScopeEntry("domain", "example.com")],
        params=DiscoveryParams(subdomains=[], ports=[443], run_asri=True), now=NOW,
    )
    assert job.stats["asri_runs"] > 0
    asri_ev = [e for f in db_session.query(Finding).filter_by(job_id=job.id)
               for e in f.evidence if e.kind == "asri_analysis"]
    assert asri_ev and "advisory only" in asri_ev[0].summary
    # ASRI never elevates confidence to 'verified'
    assert all(f.confidence.value != "verified"
               for f in db_session.query(Finding).filter_by(job_id=job.id))


# ---- API endpoints --------------------------------------------------------

def test_discovery_api_end_to_end(client):
    from artex.api.discovery import get_probe_backend
    from artex.main import app

    app.dependency_overrides[get_probe_backend] = lambda: SyntheticProbeBackend(_zone())
    try:
        r = client.post("/assessments", json={
            "name": "api-disc",
            "targets": [{"kind": "domain", "value": "example.com"}]})
        aid = r.json()["id"]
        client.post(f"/assessments/{aid}/authorize",
                    json={"approved_by": "owner@example.com", "intensity": "safe"})

        r = client.post(f"/assessments/{aid}/discovery",
                        json={"subdomains": ["api"], "ports": [443]})
        assert r.status_code == 201, r.text
        job = r.json()
        assert job["status"] == "completed"
        jid = job["id"]

        assets = client.get(f"/discovery/{jid}/assets").json()
        assert any(a["kind"] == "host" and a["value"] == "example.com" for a in assets)

        findings = client.get(f"/discovery/{jid}/findings").json()
        assert any("Exposed API documentation" in f["title"] for f in findings)
        # evidence present with hash
        api_doc = next(f for f in findings if "Exposed API documentation" in f["title"])
        assert api_doc["evidence"][0]["sha256"]

        # ASRI analyze endpoint is advisory, does not verify
        analyzed = client.post(f"/discovery/{jid}/analyze").json()
        assert analyzed["analyzed"] > 0
        assert all("not proof" in r["note"].lower() for r in analyzed["results"])
        after = client.get(f"/discovery/{jid}/findings").json()
        assert all(f["confidence"] != "verified" for f in after)
    finally:
        app.dependency_overrides.pop(get_probe_backend, None)


def test_discovery_requires_authorization(client):
    r = client.post("/assessments", json={
        "name": "unauth", "targets": [{"kind": "domain", "value": "example.com"}]})
    aid = r.json()["id"]
    r = client.post(f"/assessments/{aid}/discovery", json={})
    assert r.status_code == 409  # not authorized

"""Black-box discovery API (operator-initiated; no source upload).

Operator-gated and audited. Builds a gate-guarded LiveHttpBackend from the
assessment's authorized scope, so every fetch inherits scope enforcement, SSRF
defenses, DNS/IP pinning, redirect re-validation, TLS verification and limits.
Read-only. No assessment begins without the authenticated operator calling this.
"""
from __future__ import annotations

import datetime as dt
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..auth.deps import require_operator
from ..authorization import AuthorizationRecord, ScopeEntry, in_scope
from ..db import get_session
from ..engines.blackbox import (
    BlackBoxClient,
    BlackBoxDiscoveryEngine,
    build_multi_report,
    build_personas,
    build_report,
    discover_personas,
)
from ..engines.accesscontrol.verifier import LiveHttpBackend
from ..engines.preflight import run_preflight
from ..models import Assessment, AssessmentStatus, AuditEvent, OperatorAccount

router = APIRouter(tags=["blackbox"])


def get_preflight():
    """Preflight runner dependency. Returns a callable (target_host)->PreflightResult.
    Overridable in tests. Default performs the real direct-egress check against
    neutral control hosts (never the assessment target)."""
    def _run(target_host: str):
        return run_preflight(target_host=target_host)
    return _run


class PersonaSpec(BaseModel):
    model_config = {"extra": "forbid"}
    name: str = Field(min_length=1, max_length=64)
    credential_env: str | None = Field(default=None, max_length=128)  # env var NAME, not a secret
    role: str = Field(default="user", max_length=32)


class BlackBoxIn(BaseModel):
    model_config = {"extra": "forbid"}
    base_url: str = Field(min_length=1)
    origin: str = Field(default="real_target", pattern="^(fixture|real_target)$")
    allow_http: bool = False
    max_pages: int = Field(default=25, ge=1, le=200)
    max_fetches: int = Field(default=200, ge=1, le=1000)
    personas: list[PersonaSpec] | None = None   # authorized test identities (credential by env ref)


def _auth_record(a: Assessment, operator_id: str) -> AuthorizationRecord:
    auth = a.authorization
    status = "running" if a.status == AssessmentStatus.running else "authorized"
    return AuthorizationRecord(
        approved_by=auth.approved_by, approved_at=auth.approved_at,
        intensity="validated", expires_at=auth.expires_at, status=status,
        operator_id=operator_id, assessment_id=a.id)


@router.get("/ops/preflight")
def ops_preflight(operator: OperatorAccount = Depends(require_operator),
                  preflight=Depends(get_preflight)):
    """On-demand environment readiness check (operator-gated). Contacts only
    neutral control hosts, never any assessment target."""
    return preflight(None).to_dict()


@router.post("/assessments/{assessment_id}/blackbox")
def blackbox_discover(assessment_id: str, payload: BlackBoxIn,
                      session: Session = Depends(get_session),
                      operator: OperatorAccount = Depends(require_operator),
                      preflight=Depends(get_preflight)):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    if a.authorization is None:
        raise HTTPException(409, "assessment is not authorized")

    scope = [ScopeEntry(kind=t.kind.value, value=t.value) for t in a.targets]
    if in_scope(payload.base_url, scope) is None:
        raise HTTPException(400, "base_url host is not in the authorized assessment scope")

    # Real-target runs require a suitable direct-egress environment. A failed
    # preflight PREVENTS the assessment from starting (no fallback to a proxy).
    if payload.origin == "real_target":
        target_host = urlsplit(payload.base_url).hostname
        pf = preflight(target_host)
        if not pf.suitable:
            raise HTTPException(status_code=503, detail={
                "error": "environment_unsuitable_for_real_target",
                "message": "Direct DNS/HTTPS egress is required and was not confirmed; "
                           "assessment not started. ARTEX does not use a proxy fallback.",
                "preflight": pf.to_dict()})

    port = urlsplit(payload.base_url).port
    allowed_ports = {80, 443, 8080, 8443} | ({port} if port else set())
    backend = LiveHttpBackend(
        _auth_record(a, operator.id), scope,
        allow_http=payload.allow_http, allowed_ports=allowed_ports)

    if payload.personas:
        personas = build_personas([p.model_dump() for p in payload.personas])
        mpr = discover_personas(backend, payload.base_url, personas,
                                origin=payload.origin, max_pages=payload.max_pages,
                                max_fetches=payload.max_fetches)
        report = build_multi_report(mpr)
        session.add(AuditEvent(
            assessment_id=a.id, actor=f"operator:{operator.username}",
            action="blackbox_discovery_multipersona", decision="allow",
            detail={"operator_id": operator.id, "base_url": payload.base_url,
                    "origin": payload.origin,
                    "personas": [p.name for p in personas],
                    "signals": len(mpr.comparison.get("signals", []))}))
        session.commit()
        return report

    client = BlackBoxClient(backend, max_fetches=payload.max_fetches)
    result = BlackBoxDiscoveryEngine().run(
        client, payload.base_url, origin=payload.origin, max_pages=payload.max_pages,
        scope=scope)
    session.add(AuditEvent(
        assessment_id=a.id, actor=f"operator:{operator.username}",
        action="blackbox_discovery", decision="allow",
        detail={"operator_id": operator.id, "base_url": payload.base_url,
                "origin": payload.origin, "pages": len(result.pages),
                "endpoints": len(result.endpoints), "fetches": client.fetches}))
    session.commit()
    return build_report(result)

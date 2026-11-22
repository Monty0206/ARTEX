"""Phase 6 access-control analysis + demonstration-report API (operator-gated)."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..auth.deps import require_operator
from ..db import get_session
from ..engines.accesscontrol.engine import AccessControlEngine
from ..engines.accesscontrol.report import build_report, render_html
from ..models import Assessment, AuditEvent, OperatorAccount

router = APIRouter(tags=["access-control"])


class AnalyzeIn(BaseModel):
    model_config = {"extra": "forbid"}
    source_root: str = Field(min_length=1)


class OrchestrateIn(BaseModel):
    model_config = {"extra": "forbid"}
    source_root: str = Field(min_length=1)
    origin: str = Field(default="fixture", pattern="^(fixture|real_target)$")


@router.post("/assessments/{assessment_id}/access-control/analyze")
def analyze(assessment_id: str, payload: AnalyzeIn,
            session: Session = Depends(get_session),
            operator: OperatorAccount = Depends(require_operator)):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    root = Path(payload.source_root)
    if not root.is_dir():
        raise HTTPException(400, "source_root is not a directory")

    engine = AccessControlEngine()
    routes, acfindings = engine.analyze_source_tree(str(root))
    ids = engine.persist(session, assessment_id, acfindings)
    session.add(AuditEvent(
        assessment_id=assessment_id, actor=f"operator:{operator.username}",
        action="access_control_analyze", decision="allow",
        detail={"operator_id": operator.id, "source_root": str(root),
                "routes": len(routes), "findings": len(ids)}))
    session.commit()

    vulns = [f for f in acfindings if f.weakness != "protected"]
    return {"assessment_id": assessment_id, "routes_analyzed": len(routes),
            "findings": len(ids), "vulnerabilities": len(vulns),
            "protected": len(acfindings) - len(vulns)}


@router.post("/assessments/{assessment_id}/orchestrate")
def orchestrate(assessment_id: str, payload: OrchestrateIn,
                session: Session = Depends(get_session),
                operator: OperatorAccount = Depends(require_operator)):
    """Run the autonomous workflow (discover config permitting -> analyze source ->
    prioritize -> propose validation -> report). Runtime validation is NOT executed
    here: it requires an operator-approved live verifier configuration and runs
    through the deterministic gate. Operator-gated and audited."""
    from pathlib import Path

    from ..engines.orchestrator import AssessmentOrchestrator

    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    if not Path(payload.source_root).is_dir():
        raise HTTPException(400, "source_root is not a directory")

    run = AssessmentOrchestrator(session).run(
        assessment_id, source_root=payload.source_root, origin=payload.origin,
        approve_validation=False, operator_id=operator.id)
    return {
        "run_id": run.run_id, "authorized": run.authorized, "origin": run.origin,
        "steps": run.steps, "coverage": run.coverage,
        "prioritized": run.prioritized, "proposed_validations": run.proposed_validations,
        "summary": run.report["summary"] if run.report else None,
        "notes": run.notes,
    }


@router.get("/assessments/{assessment_id}/access-control/report")
def report_json(assessment_id: str, session: Session = Depends(get_session),
                operator: OperatorAccount = Depends(require_operator)):
    if session.get(Assessment, assessment_id) is None:
        raise HTTPException(404, "assessment not found")
    return build_report(session, assessment_id)


@router.get("/assessments/{assessment_id}/access-control/report.html",
            response_class=HTMLResponse)
def report_html(assessment_id: str, session: Session = Depends(get_session),
                operator: OperatorAccount = Depends(require_operator)):
    if session.get(Assessment, assessment_id) is None:
        raise HTTPException(404, "assessment not found")
    return HTMLResponse(render_html(build_report(session, assessment_id)))

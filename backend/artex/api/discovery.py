"""Discovery API — initiate and inspect public attack-surface discovery jobs."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_session
from ..engines.discovery import LiveProbeBackend, ProbeBackend
from ..engines.discovery.engine import DiscoveryParams, PublicSurfaceDiscoveryEngine
from ..models import Asset, Confidence, DiscoveryJob, Evidence, Finding
from ..schemas import AssetOut, DiscoveryStartIn, FindingOut, JobOut
from .ai import get_router as get_asri_router
from .assessments import _auth_record, _scope_entries
from ..models import Assessment

router = APIRouter(tags=["discovery"])


def get_probe_backend() -> ProbeBackend:
    """Default live backend. Overridden in tests with a synthetic backend."""
    return LiveProbeBackend()


def _params_from(payload: DiscoveryStartIn) -> DiscoveryParams:
    base = DiscoveryParams()
    return DiscoveryParams(
        subdomains=payload.subdomains if payload.subdomains is not None else base.subdomains,
        ports=payload.ports if payload.ports is not None else base.ports,
        api_doc_paths=payload.api_doc_paths if payload.api_doc_paths is not None else base.api_doc_paths,
        sensitive_paths=payload.sensitive_paths if payload.sensitive_paths is not None else base.sensitive_paths,
        extra_hosts=payload.extra_hosts,
        max_requests=payload.max_requests,
        min_interval_s=payload.min_interval_s,
        request_timeout_s=payload.request_timeout_s,
        intensity_cap=payload.intensity_cap,
        run_asri=payload.run_asri,
        asri_max_findings=payload.asri_max_findings,
    )


@router.post("/assessments/{assessment_id}/discovery", response_model=JobOut, status_code=201)
def start_discovery(
    assessment_id: str,
    payload: DiscoveryStartIn,
    session: Session = Depends(get_session),
    backend: ProbeBackend = Depends(get_probe_backend),
):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    if a.authorization is None:
        raise HTTPException(409, "assessment is not authorized; authorize before discovery")

    params = _params_from(payload)
    asri = get_asri_router() if params.run_asri else None
    engine = PublicSurfaceDiscoveryEngine(backend, router=asri)
    job = engine.run_job(
        session,
        assessment_id=a.id,
        auth=_auth_record(a),
        scope=_scope_entries(a),
        params=params,
    )
    return job


@router.get("/assessments/{assessment_id}/discovery", response_model=list[JobOut])
def list_jobs(assessment_id: str, session: Session = Depends(get_session)):
    rows = session.execute(
        select(DiscoveryJob).where(DiscoveryJob.assessment_id == assessment_id)
    ).scalars().all()
    return list(rows)


@router.get("/discovery/{job_id}", response_model=JobOut)
def get_job(job_id: str, session: Session = Depends(get_session)):
    job = session.get(DiscoveryJob, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return job


@router.get("/discovery/{job_id}/assets", response_model=list[AssetOut])
def job_assets(job_id: str, session: Session = Depends(get_session)):
    rows = session.execute(select(Asset).where(Asset.job_id == job_id)).scalars().all()
    return list(rows)


@router.get("/discovery/{job_id}/findings", response_model=list[FindingOut])
def job_findings(job_id: str, session: Session = Depends(get_session)):
    rows = session.execute(select(Finding).where(Finding.job_id == job_id)).scalars().all()
    return list(rows)


@router.post("/discovery/{job_id}/analyze")
def analyze_job(job_id: str, session: Session = Depends(get_session)):
    """Run ASRI independent analysis over a job's exposed/suspected findings.

    Advisory only — never elevates a finding to 'verified'.
    """
    from ..ai.asri import compare

    job = session.get(DiscoveryJob, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    asri = get_asri_router()
    findings = session.execute(
        select(Finding).where(
            Finding.job_id == job_id,
            Finding.confidence.in_([Confidence.exposed, Confidence.discovered]),
        )
    ).scalars().all()

    results = []
    for f in findings:
        ev = [e.summary for e in f.evidence if e.kind != "asri_analysis"]
        cmp = compare(asri, f.title, evidence=ev, assessment_id=job.assessment_id)
        session.add(Evidence(
            finding_id=f.id, kind="asri_analysis",
            summary=f"ASRI advisory verdict: {cmp.verdict} (advisory only)",
            data={"verdict": cmp.verdict, "agreement": cmp.agreement,
                  "advisory_confidence": cmp.advisory_confidence,
                  "additional_tests": cmp.additional_tests, "note": cmp.note,
                  "source": "asri"},
            sha256="",
        ))
        results.append({
            "finding_id": f.id, "title": f.title, "confidence": f.confidence.value,
            "asri_verdict": cmp.verdict, "advisory_confidence": cmp.advisory_confidence,
            "additional_tests": cmp.additional_tests, "note": cmp.note,
        })
    session.commit()
    return {"job_id": job_id, "analyzed": len(results), "results": results}

"""Access-control analysis engine (Phase 6) — orchestration + persistence.

Pipeline: static analysis -> deterministic checks -> exposure-path -> persist as
Findings/Evidence. Optional runtime verification upgrades a 'potential'/'source'
finding to 'runtime_confirmed' with sanitized evidence. A demonstration can run
before/after a fix. Nothing here bypasses the Phase 5 gate; controlled writes go
through ControlledWriteService.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import Confidence, Evidence, Finding, Severity
from .checks import analyze_routes
from .exposure import build_path
from .models import ACFinding, RouteModel
from .static_analyzer import FastAPIPythonAnalyzer

_CLASS_TO_CONFIDENCE = {
    "runtime_confirmed": Confidence.verified,
    "source_weakness": Confidence.exposed,
    "potential": Confidence.discovered,
    "protected": Confidence.reachable,
}


def _sha(data) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


def explain(acf: ACFinding) -> dict:
    """The 7-point 'how access occurs' explanation."""
    bp = (acf.exposure_path or {}).get("break_point")
    verified = (acf.ac_class == "runtime_confirmed")
    return {
        "1_protected_resource": acf.exposed,
        "2_how_discovered": f"static analysis of {acf.file}:{acf.line} ({acf.method} {acf.endpoint})",
        "3_control_that_should_prevent": f"requires: {acf.required_privilege}",
        "4_weakness": f"{acf.weakness} (break point: {bp or 'n/a'})",
        "5_potential_impact": acf.exposed,
        "6_artex_verified": (
            "runtime: unauthorized access reproduced with a controlled test persona"
            if verified else
            "source-level only: control is missing/ineffective in code; not yet runtime-verified"
            if acf.ac_class in ("source_weakness", "potential") else "endpoint appears protected"),
        "7_inference_vs_verified": (
            "VERIFIED runtime unauthorized access" if verified
            else f"INFERENCE ({acf.ac_class}): {acf.inference_note or 'requires runtime validation'}"),
    }


class AccessControlEngine:
    name = "access_control"
    phase = 6

    def __init__(self, analyzer=None):
        self.analyzer = analyzer or FastAPIPythonAnalyzer()

    # ---- static analysis ----------------------------------------------------

    def analyze_source_tree(self, root: str) -> tuple[list[RouteModel], list[ACFinding]]:
        routes = self.analyzer.analyze_tree(root)
        acfindings = analyze_routes(routes)
        route_by_key = {(r.method, r.path): r for r in routes}
        for acf in acfindings:
            r = route_by_key.get((acf.method, acf.endpoint))
            if r is not None:
                path = build_path(r)
                acf.exposure_path = {
                    "endpoint": path.endpoint, "method": path.method,
                    "break_point": path.break_point, "explanation": path.explanation,
                    "nodes": [vars(n) for n in path.nodes],
                }
        return routes, acfindings

    # ---- persistence --------------------------------------------------------

    def persist(self, session: Session, assessment_id: str,
                acfindings: list[ACFinding]) -> list[str]:
        ids = []
        for acf in acfindings:
            if acf.weakness == "protected":
                # record protected endpoints as info findings (for the diff/report)
                conf, sev = Confidence.reachable, Severity.info
            else:
                conf = _CLASS_TO_CONFIDENCE.get(acf.ac_class, Confidence.unknown)
                sev = Severity(acf.severity)
            f = Finding(
                assessment_id=assessment_id, engine=self.name,
                title=f"[{acf.weakness}] {acf.method} {acf.endpoint}",
                description=acf.actual_behaviour, severity=sev, confidence=conf,
                scope_ref=acf.endpoint, remediation=acf.remediation,
            )
            # evidence: source refs, exposure path, explanation
            f.evidence.append(Evidence(
                kind="source_evidence", summary=f"{acf.file}:{acf.line}",
                data={"weakness": acf.weakness, "ac_class": acf.ac_class,
                      "required_privilege": acf.required_privilege,
                      "auth_missing": acf.auth_missing,
                      "authz_insufficient": acf.authz_insufficient,
                      "exposed": acf.exposed, "source_evidence": acf.source_evidence,
                      "inference_note": acf.inference_note},
                sha256=_sha(acf.source_evidence)))
            if acf.exposure_path:
                f.evidence.append(Evidence(kind="exposure_path", summary="exposure path",
                                           data=acf.exposure_path, sha256=_sha(acf.exposure_path)))
            if acf.weakness != "protected":
                expl = explain(acf)
                f.evidence.append(Evidence(kind="ac_explanation", summary="how access occurs",
                                           data=expl, sha256=_sha(expl)))
            if acf.regression_test:
                f.evidence.append(Evidence(kind="regression_test",
                                           summary="suggested regression test",
                                           data={"test": acf.regression_test}, sha256=""))
            session.add(f)
            session.flush()
            ids.append(f.id)
        session.commit()
        return ids

    # ---- runtime verification (read-only) ----------------------------------

    def attach_runtime_evidence(self, session: Session, finding_id: str, result,
                                *, provenance: dict | None = None) -> None:
        """Attach sanitized runtime evidence; upgrade confidence if unauthorized
        access was reproduced."""
        f = session.get(Finding, finding_id)
        if f is None:
            return
        f.evidence.append(Evidence(
            kind="http_exchange",
            summary=f"runtime {result.scenario} as {result.persona}: "
                    f"{'UNAUTHORIZED ACCESS' if result.unauthorized_access else 'denied/ok'}",
            data=result.evidence, redacted=True,
            original_sha256=result.evidence.get("original_sha256", ""),
            provenance={**(provenance or {}), "scenario": result.scenario,
                        "persona": result.persona, "observed_at": dt.datetime.now(dt.timezone.utc).isoformat()},
            sha256=_sha(result.evidence)))
        if result.unauthorized_access:
            f.confidence = Confidence.verified   # runtime-confirmed
        session.commit()

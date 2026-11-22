"""Autonomous assessment orchestrator (Phase 7, Stage E/F).

Coordinates ARTEX's existing deterministic modules into the 13-step workflow:
receive assessment -> verify scope/permissions -> discover assets -> analyze
source -> correlate endpoints -> reconstruct architecture -> identify weaknesses
-> prioritize -> propose validation -> OPERATOR APPROVAL -> permitted validation
-> correlate evidence -> report.

The deterministic authorization gate remains the final authority: discovery runs
through the Phase 2 gate, runtime validation runs through the gate-guarded
verifier, and controlled writes still go through the Phase 5 ControlledWriteService
(this orchestrator never writes). AI/engines cannot grant approval — validation
only runs when an operator explicitly approves (`approve_validation` + operator id).

`origin` ("fixture" | "real_target") is stamped on all findings so a report never
presents fixture results as real-world evidence.
"""
from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from ..authorization import AuthorizationRecord, ScopeEntry
from ..models import Assessment, AssessmentStatus, AuditEvent
from .accesscontrol.engine import AccessControlEngine
from .accesscontrol.frameworks import MultiFrameworkAnalyzer
from .accesscontrol.report import build_report

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CLASS_RANK = {"runtime_unauthorized_confirmed": 0, "source_weakness": 1,
               "potential": 2, "inconclusive": 3, "runtime_reachable": 4, "protected": 5}
_SCENARIO_FOR = {
    "bola": "bola_cross_user", "unauthorized_write": "no_authentication",
    "missing_authentication": "no_authentication", "unprotected_admin": "no_authentication",
    "bfla": "bfla_user_to_admin", "excessive_data_exposure": "excessive_exposure",
}


@dataclass
class AssessmentRun:
    run_id: str
    assessment_id: str
    origin: str
    authorized: bool
    steps: list[dict] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    prioritized: list[dict] = field(default_factory=list)
    proposed_validations: list[dict] = field(default_factory=list)
    performed_validations: list[dict] = field(default_factory=list)
    report: dict | None = None
    notes: list[str] = field(default_factory=list)


class AssessmentOrchestrator:
    def __init__(self, session: Session, now: dt.datetime | None = None):
        self.session = session
        self.now = now

    def _step(self, run: AssessmentRun, name: str, status: str, detail=None):
        run.steps.append({"step": name, "status": status, "detail": detail or {}})

    def _auth_record(self, a: Assessment) -> AuthorizationRecord | None:
        auth = a.authorization
        if auth is None:
            return None
        status = "running" if a.status == AssessmentStatus.running else "authorized"
        return AuthorizationRecord(
            approved_by=auth.approved_by, approved_at=auth.approved_at,
            intensity=auth.intensity, expires_at=auth.expires_at, status=status,
            operator_id=auth.operator_id, assessment_id=a.id)

    def _scope(self, a: Assessment) -> list[ScopeEntry]:
        return [ScopeEntry(kind=t.kind.value, value=t.value) for t in a.targets]

    def run(self, assessment_id: str, *, source_root: str | None = None,
            origin: str = "fixture", discovery_backend=None, discovery_params=None,
            verifier=None, base_url: str | None = None, personas: dict | None = None,
            path_values: dict | None = None,
            approve_validation: bool = False, operator_id: str | None = None) -> AssessmentRun:
        run = AssessmentRun(run_id=uuid.uuid4().hex, assessment_id=assessment_id, origin=origin,
                            authorized=False)

        # 1. Receive assessment.
        a = self.session.get(Assessment, assessment_id)
        if a is None:
            self._step(run, "receive_assessment", "error", {"reason": "not found"})
            return run
        self._step(run, "receive_assessment", "ok", {"name": a.name})

        # 2. Verify scope + permissions.
        auth = self._auth_record(a)
        scope = self._scope(a)
        if auth is None or auth.status not in ("authorized", "running") or not scope:
            self._step(run, "verify_scope_permissions", "blocked",
                       {"reason": "assessment not authorized or has empty scope"})
            run.notes.append("Assessment is not authorized; no discovery/validation performed.")
            return run
        run.authorized = True
        self._step(run, "verify_scope_permissions", "ok",
                   {"targets": [t.value for t in a.targets], "intensity": auth.intensity})

        # 3. Discover real application assets (Phase 2 engine, gated).
        discovered_paths: set[str] = set()
        if discovery_backend is not None:
            from .discovery.engine import DiscoveryParams, PublicSurfaceDiscoveryEngine
            job = PublicSurfaceDiscoveryEngine(discovery_backend).run_job(
                self.session, assessment_id=a.id, auth=auth, scope=scope,
                params=discovery_params or DiscoveryParams(), now=self.now)
            self._step(run, "discover_assets", "ok",
                       {"job_id": job.id, "stats": job.stats, "origin": origin})
        else:
            self._step(run, "discover_assets", "skipped", {"reason": "no discovery backend"})

        # 4. Analyze available source code (multi-framework).
        ac = AccessControlEngine(analyzer=MultiFrameworkAnalyzer())
        finding_ids: list[str] = []
        acfindings = []
        if source_root:
            routes, acfindings = ac.analyze_source_tree(source_root)
            finding_ids = ac.persist(self.session, a.id, acfindings, origin=origin)
            run.coverage = ac.analyzer.last_coverage.as_dict() if hasattr(ac.analyzer, "last_coverage") else {}
            discovered_paths |= {r.path for r in routes}
            self._step(run, "analyze_source", "ok",
                       {"routes": len(routes), "findings": len(finding_ids), "coverage": run.coverage})
        else:
            self._step(run, "analyze_source", "skipped", {"reason": "no source root"})

        # 5. Discover + correlate endpoints.
        self._step(run, "correlate_endpoints", "ok",
                   {"source_endpoints": len(discovered_paths)})

        # 6. Reconstruct architecture (exposure paths already attached per finding).
        self._step(run, "reconstruct_architecture", "ok",
                   {"exposure_paths": sum(1 for f in acfindings if f.exposure_path)})

        # 7-8. Identify + prioritize weaknesses.
        prioritized = sorted(
            [{"finding_id": fid, "weakness": f.weakness, "endpoint": f.endpoint,
              "method": f.method, "severity": f.severity, "ac_class": f.ac_class}
             for fid, f in zip(finding_ids, acfindings) if f.weakness != "protected"],
            key=lambda x: (_SEV_RANK.get(x["severity"], 9), _CLASS_RANK.get(x["ac_class"], 9)))
        run.prioritized = prioritized
        self._step(run, "identify_prioritize", "ok", {"count": len(prioritized)})

        # 9. Propose validation steps (no execution).
        for p in prioritized:
            scenario = _SCENARIO_FOR.get(p["weakness"])
            if scenario and p["ac_class"] in ("source_weakness", "potential", "inconclusive"):
                run.proposed_validations.append(
                    {"finding_id": p["finding_id"], "endpoint": p["endpoint"],
                     "method": p["method"], "scenario": scenario, "read_only": True})
        self._step(run, "propose_validation", "ok", {"proposed": len(run.proposed_validations)})

        # 10. Operator approval gate (deterministic authority, not AI).
        can_validate = approve_validation and bool(operator_id) and verifier is not None and base_url
        if not approve_validation or not operator_id:
            self._step(run, "operator_approval", "pending",
                       {"reason": "validation requires explicit operator approval + identity"})
            run.notes.append("Runtime validation NOT performed: awaiting operator approval.")
        elif verifier is None or not base_url:
            self._step(run, "operator_approval", "blocked",
                       {"reason": "approved but no verifier/base_url configured"})
        else:
            self._step(run, "operator_approval", "approved", {"operator_id": operator_id})

        # 11-12. Perform permitted validation (read-only) + correlate evidence.
        if can_validate:
            persona_map = personas or {}
            for prop in run.proposed_validations:
                scenario = prop["scenario"]
                persona = persona_map.get(
                    "attacker" if scenario in ("bola_cross_user", "bfla_user_to_admin") else "owner")
                try:
                    result, vrun = ac.verify_finding(
                        self.session, prop["finding_id"], verifier, scenario=scenario,
                        persona=persona, base_url=base_url,
                        path_values=path_values,
                        sensitive_fields=["password", "ssn", "token"])
                    run.performed_validations.append(
                        {"finding_id": prop["finding_id"], "scenario": scenario,
                         "validation_run_id": vrun, "unauthorized_access": result.unauthorized_access,
                         "status": result.status, "operator_id": operator_id})
                except Exception as exc:  # noqa: BLE001 — a failed probe is inconclusive
                    run.performed_validations.append(
                        {"finding_id": prop["finding_id"], "scenario": scenario,
                         "error": str(exc)})
            self._step(run, "perform_validation", "ok",
                       {"performed": len(run.performed_validations)})
        else:
            self._step(run, "perform_validation", "skipped", {})

        # 13. Produce report.
        run.report = build_report(self.session, a.id)
        self._step(run, "produce_report", "ok",
                   {"summary": run.report["summary"]})

        self.session.add(AuditEvent(
            assessment_id=a.id, actor=f"operator:{operator_id}" if operator_id else "orchestrator",
            action="assessment_orchestration", decision="allow",
            detail={"run_id": run.run_id, "origin": origin,
                    "validation_performed": can_validate,
                    "proposed": len(run.proposed_validations),
                    "performed": len(run.performed_validations)}))
        self.session.commit()
        return run

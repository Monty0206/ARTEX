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
import re
import uuid
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import Confidence, Evidence, Finding, Severity
from .checks import analyze_routes
from .exposure import build_path
from .models import ACFinding, RouteModel
from .static_analyzer import FastAPIPythonAnalyzer

_CLASS_TO_CONFIDENCE = {
    "runtime_confirmed": Confidence.verified,
    "runtime_unauthorized_confirmed": Confidence.verified,
    "source_weakness": Confidence.exposed,
    "potential": Confidence.discovered,
    "protected": Confidence.reachable,
    "inconclusive": Confidence.unknown,
    "observed": Confidence.discovered,
}


def _sha(data) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


def endpoint_matches(template: str, url: str) -> bool:
    """True if a request URL's path matches an endpoint template (/a/{id}/b)."""
    path = urlsplit(url).path or url
    pattern = "^" + re.sub(r"\{[^/}]+\}|<[^/>]+>", r"[^/]+", re.escape(template)
                           .replace(r"\{", "{").replace(r"\}", "}").replace(r"\<", "<").replace(r"\>", ">")) + "/?$"
    return re.match(pattern, path) is not None


def _finding_method(f) -> str | None:
    m = re.search(r"\]\s*([A-Z]+)\s", f.title or "")
    return m.group(1) if m else None


def _params(template: str) -> list[str]:
    return [a or b for a, b in re.findall(r"\{(\w+)\}|<(?:\w+:)?(\w+)>", template)]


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
                acfindings: list[ACFinding], *, origin: str = "fixture") -> list[str]:
        """Persist findings. `origin` marks whether these came from a real
        authorized target or a test fixture — reports surface it so fixture
        results are never presented as real-world evidence."""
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
                      "inference_note": acf.inference_note, "origin": origin},
                provenance={"origin": origin},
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
                                *, validation_run_id: str | None = None,
                                provenance: dict | None = None) -> str | None:
        """Attach sanitized runtime evidence, correlated to the finding.

        The evidence records whether the runtime request's endpoint+method match
        the finding (`matched`). A finding is only upgraded to runtime-confirmed
        when a MATCHED request actually obtained unauthorized access — a mismatched
        or non-unauthorized request is recorded but never confirms the finding.
        Returns the validation_run_id.
        """
        f = session.get(Finding, finding_id)
        if f is None:
            return None
        run_id = validation_run_id or uuid.uuid4().hex
        f_method = _finding_method(f)
        matched = (endpoint_matches(f.scope_ref, result.url)
                   and (f_method is None or f_method == result.method))
        confirms = bool(matched and result.unauthorized_access)

        f.evidence.append(Evidence(
            kind="http_exchange",
            summary=(f"runtime {result.scenario} as {result.persona}: "
                     f"{'UNAUTHORIZED ACCESS' if result.unauthorized_access else 'denied/ok'}"
                     f"{'' if matched else ' [endpoint/method MISMATCH — not counted]'}"),
            data=result.evidence, redacted=True,
            original_sha256=result.evidence.get("original_sha256", ""),
            provenance={
                **(provenance or {}),
                "validation_run_id": run_id, "finding_id": f.id,
                "assessment_id": f.assessment_id,
                "scenario": result.scenario, "persona": result.persona,
                "method": result.method, "request_url": result.evidence.get("request", {}).get("url"),
                "finding_endpoint": f.scope_ref, "finding_method": f_method,
                "matched": matched, "unauthorized_access": result.unauthorized_access,
                "status": result.status, "reachable": result.reachable, "error": result.error,
                "confirms_finding": confirms,
                "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            },
            sha256=_sha(result.evidence)))
        if confirms:
            f.confidence = Confidence.verified   # runtime-confirmed (matched + unauthorized)
        session.commit()
        return run_id

    def verify_finding(self, session: Session, finding_id: str, verifier, *,
                       scenario: str, persona, base_url: str,
                       path_values: dict | None = None, sensitive_fields=None,
                       validation_run_id: str | None = None):
        """Drive a runtime check FROM the finding so the request provably uses the
        finding's exact endpoint + HTTP method, then attach correlated evidence."""
        f = session.get(Finding, finding_id)
        if f is None:
            raise ValueError("finding not found")
        method = _finding_method(f) or "GET"
        endpoint = f.scope_ref
        try:
            path = endpoint.format(**(path_values or {p: f"test-{p}" for p in _params(endpoint)}))
        except (KeyError, IndexError):
            path = endpoint
        url = base_url.rstrip("/") + path

        if scenario == "no_authentication":
            result = verifier.no_auth(method, url)
        elif scenario == "bola_cross_user":
            result = verifier.cross_user_bola(method, url, persona)
        elif scenario == "bfla_user_to_admin":
            result = verifier.ordinary_to_admin_bfla(method, url, persona)
        elif scenario == "excessive_exposure":
            result = verifier.excessive_exposure(method, url, persona, sensitive_fields or [])
        elif scenario == "legitimate_access":
            result = verifier.legitimate(method, url, persona)
        else:
            raise ValueError(f"unknown scenario '{scenario}'")

        run_id = self.attach_runtime_evidence(session, finding_id, result,
                                              validation_run_id=validation_run_id)
        return result, run_id

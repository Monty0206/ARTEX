"""ASRI cross-model comparison.

Runs the same finding/hypothesis past multiple roles and diffs their
conclusions, surfacing:
  - agreement
  - disagreement
  - unsupported assumptions
  - missing evidence
  - additional tests required

Hard rule (ADR-0006 / MODEL_POLICY §4): model agreement is NEVER proof of a
vulnerability. This engine returns an advisory consensus object; it cannot set a
finding to "verified". Only deterministic evidence does that.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .router import ModelRouter, RoutedResult


@dataclass
class RoleOpinion:
    role: str
    model: str
    asserts_vulnerability: bool
    confidence: float
    assumptions: list[str] = field(default_factory=list)
    recommended_tests: list[str] = field(default_factory=list)
    evidence_cited: list[str] = field(default_factory=list)
    fell_back: bool = False


@dataclass
class Comparison:
    hypothesis: str
    opinions: list[RoleOpinion]
    agreement: bool
    assertion_split: dict          # {"assert": n, "refute": n}
    unsupported_assumptions: list[str]
    missing_evidence: bool
    additional_tests: list[str]
    advisory_confidence: float     # mean confidence, ADVISORY ONLY
    verdict: str                   # "needs_evidence" | "advisory_support" | "advisory_doubt"
    note: str = (
        "Advisory only. Model agreement is not proof. A finding becomes 'verified' "
        "solely via deterministic evidence, never via this comparison."
    )


def _opinion_from(result: RoutedResult) -> RoleOpinion:
    a = result.response.analysis or {}
    return RoleOpinion(
        role=result.role,
        model=result.response.model,
        asserts_vulnerability=bool(a.get("asserts_vulnerability", False)),
        confidence=float(a.get("confidence", 0.0)),
        assumptions=list(a.get("assumptions", [])),
        recommended_tests=list(a.get("recommended_tests", [])),
        evidence_cited=list(a.get("evidence_cited", [])),
        fell_back=result.fell_back,
    )


def compare(
    router: ModelRouter,
    hypothesis: str,
    *,
    evidence: list[str] | None = None,
    roles: tuple[str, ...] = ("research", "coder", "reviewer", "lead"),
    assessment_id: str | None = None,
) -> Comparison:
    evidence = evidence or []
    context = {"hypothesis": hypothesis, "evidence": evidence}
    prompt = (
        f"Hypothesis under authorized assessment: {hypothesis}\n"
        f"Evidence available ({len(evidence)} item(s)): {evidence}\n"
        "Return a JSON object with keys: asserts_vulnerability (bool), "
        "confidence (0-1), assumptions (list), recommended_tests (list), "
        "evidence_cited (list)."
    )

    opinions = [
        _opinion_from(
            router.route(role, prompt, context=context, assessment_id=assessment_id)
        )
        for role in roles
    ]

    asserts = sum(1 for o in opinions if o.asserts_vulnerability)
    refutes = len(opinions) - asserts
    agreement = asserts == 0 or refutes == 0

    unsupported = sorted({a for o in opinions for a in o.assumptions})
    additional_tests = sorted({t for o in opinions for t in o.recommended_tests})
    missing_evidence = len(evidence) == 0 or any(not o.evidence_cited for o in opinions)
    advisory_conf = round(sum(o.confidence for o in opinions) / max(1, len(opinions)), 3)

    if not evidence:
        verdict = "needs_evidence"
    elif asserts > refutes:
        verdict = "advisory_support"
    else:
        verdict = "advisory_doubt"

    return Comparison(
        hypothesis=hypothesis,
        opinions=opinions,
        agreement=agreement,
        assertion_split={"assert": asserts, "refute": refutes},
        unsupported_assumptions=unsupported,
        missing_evidence=missing_evidence,
        additional_tests=additional_tests,
        advisory_confidence=advisory_conf,
        verdict=verdict,
    )

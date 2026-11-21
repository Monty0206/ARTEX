"""AI (ASRI) API — multi-model comparison and model-intelligence status."""
from __future__ import annotations

from fastapi import APIRouter

from ..ai.asri import compare
from ..ai.router import ROLES, ModelRouter
from ..config import get_settings
from ..schemas import CompareIn, CompareOut, RoleOpinionOut

router = APIRouter(prefix="/ai", tags=["ai"])

_router_singleton: ModelRouter | None = None


def get_router() -> ModelRouter:
    global _router_singleton
    if _router_singleton is None:
        _router_singleton = ModelRouter()
    return _router_singleton


@router.get("/models")
def model_status():
    s = get_settings()
    mr = get_router()
    return {
        "ai_mode": s.ai_mode,
        "roles": {
            role: {
                "provider": mr._providers.get(role).name,  # noqa: SLF001 (status view)
                "policy": "standard open-weight / API (no abliterated models)",
            }
            for role in ROLES
        },
        "budget": {
            "monthly_cap_usd": mr.budget.monthly_cap_usd,
            "per_assessment_cap_usd": mr.budget.per_assessment_cap_usd,
            "monthly_spent_usd": mr.budget.monthly_spent,
        },
    }


@router.post("/compare", response_model=CompareOut)
def compare_finding(payload: CompareIn):
    mr = get_router()
    result = compare(
        mr,
        payload.hypothesis,
        evidence=payload.evidence,
        assessment_id=payload.assessment_id,
    )
    return CompareOut(
        hypothesis=result.hypothesis,
        agreement=result.agreement,
        assertion_split=result.assertion_split,
        unsupported_assumptions=result.unsupported_assumptions,
        missing_evidence=result.missing_evidence,
        additional_tests=result.additional_tests,
        advisory_confidence=result.advisory_confidence,
        verdict=result.verdict,
        note=result.note,
        opinions=[
            RoleOpinionOut(
                role=o.role,
                model=o.model,
                asserts_vulnerability=o.asserts_vulnerability,
                confidence=o.confidence,
                assumptions=o.assumptions,
                recommended_tests=o.recommended_tests,
                evidence_cited=o.evidence_cited,
                fell_back=o.fell_back,
            )
            for o in result.opinions
        ],
    )

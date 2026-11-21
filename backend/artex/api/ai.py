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


POLICY = "standard open-weight / API (no abliterated models)"


@router.get("/models")
def model_status():
    """Model-intelligence status for the dashboard: registered models + the
    model currently resolved for each role. Config-driven (see ModelRegistry)."""
    s = get_settings()
    mr = get_router()
    return {
        "ai_mode": s.ai_mode,
        "roles": {
            role: _role_status(mr, role)
            for role in ROLES
        },
        "models": [m.to_status() for m in mr.registry.all()],
        "budget": {
            "monthly_cap_usd": mr.budget.monthly_cap_usd,
            "per_assessment_cap_usd": mr.budget.per_assessment_cap_usd,
            "monthly_spent_usd": mr.budget.monthly_spent,
        },
    }


def _role_status(mr, role: str) -> dict:
    spec = mr.resolve_spec(role)
    # Reflect the safety gate: offline mode serves offline regardless.
    provider = "offline" if mr.settings.ai_mode == "offline" else spec.provider
    return {
        "provider": provider,
        "model_key": spec.key,
        "model_id": spec.model_id if provider != "offline" else "offline-deterministic",
        "enabled": spec.enabled,
        "policy": POLICY,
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

"""Tests for the ASRI multi-model layer: router, budget, and comparison."""
from __future__ import annotations

from artex.ai.asri import compare
from artex.ai.router import ModelRouter
from artex.ai.usage import BudgetExceeded, BudgetGuard, estimate_cost
from artex.config import Settings
from artex.engines.base import EngineContext
from artex.engines.public_surface import PublicSurfaceEngine
from artex.authorization import AuthorizationRecord, ScopeEntry
import datetime as dt


def _offline_router():
    return ModelRouter(settings=Settings(ai_mode="offline"))


def test_comparison_without_evidence_needs_evidence():
    c = compare(_offline_router(), "possible IDOR on /api/orders/{id}", evidence=[])
    assert c.verdict == "needs_evidence"
    assert c.missing_evidence is True
    # No role may assert a vulnerability with zero evidence.
    assert all(not o.asserts_vulnerability for o in c.opinions)
    assert c.unsupported_assumptions  # assumptions are surfaced


def test_comparison_runs_all_four_roles():
    c = compare(_offline_router(), "SSRF via webhook url parameter", evidence=["http_exchange#1"])
    roles = {o.role for o in c.opinions}
    assert roles == {"lead", "research", "coder", "reviewer"}


def test_comparison_is_advisory_only():
    c = compare(_offline_router(), "broken function-level authz", evidence=["log#9"])
    # The engine must never present itself as proof.
    assert "not proof" in c.note.lower()
    assert c.verdict in {"advisory_support", "advisory_doubt", "needs_evidence"}


def test_budget_guard_blocks_over_cap():
    g = BudgetGuard(monthly_cap_usd=0.001, per_assessment_cap_usd=0.001)
    try:
        g.check(assessment_id="a1", projected_usd=1.0)
    except BudgetExceeded:
        return
    raise AssertionError("BudgetExceeded was not raised")


def test_offline_calls_are_free():
    assert estimate_cost("offline-deterministic", 1000, 1000) == 0.0


def test_engine_respects_authorization_gate():
    scope = [ScopeEntry("domain", "example.com")]
    ctx_ok = EngineContext(
        assessment_id="a1",
        auth=AuthorizationRecord("owner", dt.datetime.now(dt.timezone.utc), "passive"),
        scope=scope,
    )
    res = PublicSurfaceEngine().run(ctx_ok)
    assert res.findings and res.findings[0].confidence == "discovered"

    # No authorization => every action skipped, no findings.
    ctx_no_auth = EngineContext(assessment_id="a1", auth=None, scope=scope)
    res2 = PublicSurfaceEngine().run(ctx_no_auth)
    assert res2.findings == [] and res2.skipped

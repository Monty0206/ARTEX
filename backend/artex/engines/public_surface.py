"""Engine A — Public Surface Discovery (Phase 2 skeleton).

Demonstrates the authorized lifecycle end-to-end. Real network discovery is
added incrementally; here, planning proposes passive, in-scope observations and
execution records them as 'discovered' assets. No action runs unless the
deterministic gate allows it.
"""
from __future__ import annotations

from .base import Engine, EngineContext, FindingDraft, ProposedAction


class PublicSurfaceEngine(Engine):
    name = "public_surface"
    phase = 2

    def plan(self, ctx: EngineContext) -> list[ProposedAction]:
        actions: list[ProposedAction] = []
        for entry in ctx.scope:
            if entry.kind == "domain":
                actions.append(
                    ProposedAction(
                        description="passive public-surface observation",
                        target=entry.value,
                        intensity="passive",
                        meta={"kind": "domain_observation"},
                    )
                )
        return actions

    def _execute_action(self, action: ProposedAction, ctx: EngineContext) -> list[FindingDraft]:
        # Placeholder deterministic observation. Real impl: DNS/HTTP fingerprint,
        # JS/source-map analysis — all scope-bound. Classified 'discovered'.
        return [
            FindingDraft(
                engine=self.name,
                title=f"Public host observed: {action.target}",
                description="Host is within authorized scope and was recorded for mapping.",
                severity="info",
                confidence="discovered",
                asset_value=action.target,
                evidence=[{"kind": "scope_record", "summary": f"in-scope target {action.target}"}],
            )
        ]

"""Engine interface and shared contracts.

Every engine follows the same lifecycle:

    plan(ctx) -> [ProposedAction]      # may consult ASRI for ideas
    for action in actions:
        decision = authorize(action, ...)   # deterministic gate
        if decision.allowed:
            execute(action) -> [FindingDraft]

Engines call `run()` which wires planning → authorization → execution and
guarantees no action runs without an allow Decision. Subclasses implement
`plan` and `_execute_action`; they cannot bypass the gate.
"""
from __future__ import annotations

import datetime as dt
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..authorization import (
    Action,
    AuthorizationRecord,
    Decision,
    ScopeEntry,
    authorize,
)


@dataclass
class ProposedAction:
    description: str
    target: str
    intensity: str = "safe"
    mutating: bool = False
    meta: dict = field(default_factory=dict)

    def to_action(self) -> Action:
        return Action(
            description=self.description,
            target=self.target,
            intensity=self.intensity,
            mutating=self.mutating,
        )


@dataclass
class FindingDraft:
    engine: str
    title: str
    description: str = ""
    severity: str = "info"
    confidence: str = "unknown"
    asset_value: str | None = None
    evidence: list[dict] = field(default_factory=list)
    remediation: str = ""


@dataclass
class EngineContext:
    assessment_id: str | None
    auth: AuthorizationRecord | None
    scope: list[ScopeEntry]
    now: dt.datetime | None = None
    params: dict = field(default_factory=dict)


@dataclass
class EngineResult:
    engine: str
    findings: list[FindingDraft] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    skipped: list[Decision] = field(default_factory=list)


class Engine(ABC):
    name: str = "engine"
    phase: int = 0

    @abstractmethod
    def plan(self, ctx: EngineContext) -> list[ProposedAction]:
        """Return proposed actions. Pure/advisory; no target side effects."""

    @abstractmethod
    def _execute_action(self, action: ProposedAction, ctx: EngineContext) -> list[FindingDraft]:
        """Execute a SINGLE already-authorized action. Called only after allow."""

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult(engine=self.name)
        for proposed in self.plan(ctx):
            decision = authorize(proposed.to_action(), ctx.auth, ctx.scope, now=ctx.now)
            result.decisions.append(decision)
            if not decision.allowed:
                result.skipped.append(decision)
                continue
            result.findings.extend(self._execute_action(proposed, ctx))
        return result

"""Model router — selects a provider per role, enforces budget, captures usage.

Routing rules:
  - Each of the four roles maps to a preferred provider.
  - In "offline" mode, every role uses the OfflineProvider.
  - In "auto" mode, configured providers are used; any failure (error/timeout)
    falls back to the OfflineProvider so the pipeline never hard-fails.
  - A complexity heuristic can escalate a routine task's role to a stronger one.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..config import Settings, get_settings
from .prompts import system_prompt
from .providers import (
    ClaudeProvider,
    ModalProvider,
    ModelRequest,
    ModelResponse,
    OfflineProvider,
    Provider,
)
from .usage import BudgetGuard, estimate_cost

ROLES = ("lead", "research", "coder", "reviewer")


@dataclass
class RoutedResult:
    role: str
    response: ModelResponse
    cost_usd: float
    fell_back: bool


class ModelRouter:
    def __init__(self, settings: Settings | None = None, budget: BudgetGuard | None = None):
        self.settings = settings or get_settings()
        self.offline = OfflineProvider()
        self.budget = budget or BudgetGuard(
            monthly_cap_usd=self.settings.budget_monthly_usd,
            per_assessment_cap_usd=self.settings.budget_per_assessment_usd,
        )
        self._providers = self._build_providers()

    def _build_providers(self) -> dict[str, Provider]:
        providers: dict[str, Provider] = {r: self.offline for r in ROLES}
        if self.settings.ai_mode != "auto":
            return providers
        s = self.settings
        if s.anthropic_api_key:
            providers["lead"] = ClaudeProvider(s.anthropic_api_key, s.anthropic_model)
        if s.modal_research_url:
            providers["research"] = ModalProvider(s.modal_research_url, "research-open-weight")
        if s.modal_coder_url:
            providers["coder"] = ModalProvider(s.modal_coder_url, "coder-open-weight")
        if s.modal_reviewer_url:
            providers["reviewer"] = ModalProvider(s.modal_reviewer_url, "reviewer-open-weight")
        return providers

    @staticmethod
    def escalate(role: str, complexity: float) -> str:
        """Route routine work economically; escalate hard analysis to 'lead'."""
        if role in ("research", "coder") and complexity >= 0.8:
            return "lead"
        return role

    def route(
        self,
        role: str,
        prompt: str,
        *,
        context: dict | None = None,
        assessment_id: str | None = None,
        complexity: float = 0.5,
        max_tokens: int = 800,
    ) -> RoutedResult:
        role = role if role in ROLES else "lead"
        role = self.escalate(role, complexity)
        provider = self._providers.get(role, self.offline)

        req = ModelRequest(
            role=role,
            system=system_prompt(role),
            prompt=prompt,
            max_tokens=max_tokens,
            context=context or {},
        )

        # Pre-flight budget guard using a conservative projection.
        projected = estimate_cost(
            "claude" if provider.name == "claude" else provider.name,
            prompt_tokens=len(prompt) // 4 + 200,
            completion_tokens=max_tokens,
        )
        # Offline never costs; only guard paid providers.
        if provider.name != "offline":
            self.budget.check(assessment_id, projected)

        resp = provider.generate(req)
        fell_back = False
        if not resp.ok and provider is not self.offline:
            # Fallback to offline so the pipeline continues.
            resp = self.offline.generate(req)
            fell_back = True

        cost = estimate_cost(resp.model, resp.prompt_tokens, resp.completion_tokens)
        if cost > 0:
            self.budget.record(assessment_id, cost)
        return RoutedResult(role=role, response=resp, cost_usd=cost, fell_back=fell_back)

"""Model router — config-driven model selection, budget enforcement, usage capture.

Routing:
  - Models are defined in the `ModelRegistry` (config-driven; see registry.py).
    No model-specific code lives here — new models are added by configuration.
  - For a role, the registry's highest-priority enabled model is chosen.
  - Providers are built lazily via the provider factory and cached per spec key.
  - Safety gate: in "offline" mode (or if a provider can't be built or fails),
    the built-in offline provider is used so the pipeline never hard-fails and
    never makes an unintended network call.
  - A complexity heuristic can escalate routine work to the 'lead' role.

Preserved from Phase 1: BudgetGuard, offline fallback, usage/cost accounting.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..config import Settings, get_settings
from .prompts import system_prompt
from .providers import (
    ModelRequest,
    ModelResponse,
    OfflineProvider,
    Provider,
    ProviderBuildError,
    build_provider,
)
from .registry import ROLES, ModelRegistry, ModelSpec, default_registry
from .usage import BudgetGuard, estimate_cost

__all__ = ["ROLES", "ModelRouter", "RoutedResult"]


@dataclass
class RoutedResult:
    role: str
    response: ModelResponse
    cost_usd: float
    fell_back: bool
    model_key: str


class ModelRouter:
    def __init__(
        self,
        settings: Settings | None = None,
        budget: BudgetGuard | None = None,
        registry: ModelRegistry | None = None,
    ):
        self.settings = settings or get_settings()
        self.offline = OfflineProvider()
        self.budget = budget or BudgetGuard(
            monthly_cap_usd=self.settings.budget_monthly_usd,
            per_assessment_cap_usd=self.settings.budget_per_assessment_usd,
        )
        self.registry = registry or default_registry(self.settings)
        self._provider_cache: dict[str, Provider] = {}

    # ---- resolution ---------------------------------------------------------

    def resolve_spec(self, role: str) -> ModelSpec:
        """The ModelSpec that would serve this role (never None → offline)."""
        spec = self.registry.for_role(role)
        if spec is not None:
            return spec
        return ModelSpec(
            key=f"offline-{role}", provider="offline",
            model_id="offline-deterministic", roles=[role], priority=1000,
        )

    def _provider_for(self, spec: ModelSpec) -> Provider:
        if spec.provider == "offline":
            return OfflineProvider(label=spec.model_id)
        if spec.key not in self._provider_cache:
            self._provider_cache[spec.key] = build_provider(spec)
        return self._provider_cache[spec.key]

    @staticmethod
    def escalate(role: str, complexity: float) -> str:
        """Route routine work economically; escalate hard analysis to 'lead'."""
        if role in ("research", "coder") and complexity >= 0.8:
            return "lead"
        return role

    # ---- routing ------------------------------------------------------------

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

        spec = self.resolve_spec(role)

        # Safety gate: offline mode never uses a networked provider.
        if spec.provider != "offline" and self.settings.ai_mode == "offline":
            spec = ModelSpec(
                key=f"offline-{role}", provider="offline",
                model_id="offline-deterministic", roles=[role], priority=1000,
            )

        # Apply per-model inference settings (spec wins, caller default otherwise).
        eff_max = int(spec.inference.get("max_tokens", max_tokens))
        eff_temp = float(spec.inference.get("temperature", 0.2))
        req = ModelRequest(
            role=role,
            system=system_prompt(role),
            prompt=prompt,
            max_tokens=eff_max,
            temperature=eff_temp,
            context=context or {},
        )

        # Build provider; on build failure fall back to the offline provider.
        try:
            provider = self._provider_for(spec)
        except ProviderBuildError:
            provider = self.offline
            spec = ModelSpec(
                key=f"offline-{role}", provider="offline",
                model_id="offline-deterministic", roles=[role], priority=1000,
            )

        # Budget pre-flight (paid providers only; offline is free).
        if provider.name != "offline":
            projected = self._estimate(spec, len(prompt) // 4 + 200, eff_max)
            self.budget.check(assessment_id, projected)

        resp = provider.generate(req)
        fell_back = False
        if not resp.ok and provider.name != "offline":
            resp = self.offline.generate(req)
            fell_back = True

        if provider.name == "offline" or fell_back:
            cost = 0.0
        else:
            cost = self._estimate(spec, resp.prompt_tokens, resp.completion_tokens)
            if cost > 0:
                self.budget.record(assessment_id, cost)

        return RoutedResult(
            role=role, response=resp, cost_usd=cost,
            fell_back=fell_back, model_key=spec.key,
        )

    @staticmethod
    def _estimate(spec: ModelSpec, prompt_tokens: int, completion_tokens: int) -> float:
        if spec.cost_per_1k:
            p, c = spec.cost_per_1k
            return round((prompt_tokens / 1000.0) * p + (completion_tokens / 1000.0) * c, 6)
        return estimate_cost(spec.model_id, prompt_tokens, completion_tokens)

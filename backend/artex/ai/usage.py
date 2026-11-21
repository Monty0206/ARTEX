"""Token/GPU-cost accounting and the budget guard (< $100/mo constraint)."""
from __future__ import annotations

from dataclasses import dataclass, field

# Illustrative unit costs (USD). VERIFY against live pricing before relying on
# these. Open-weight costs are amortized GPU-seconds, not per-token list prices.
COST_PER_1K_TOKENS: dict[str, tuple[float, float]] = {
    # model_label: (prompt_usd_per_1k, completion_usd_per_1k)
    "offline-deterministic": (0.0, 0.0),
    "claude": (0.003, 0.015),
    "modal-open-weight": (0.0002, 0.0002),
}


class BudgetExceeded(RuntimeError):
    pass


def estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    key = "claude" if model.startswith("claude") else model
    if key not in COST_PER_1K_TOKENS:
        key = "modal-open-weight" if model != "offline-deterministic" else "offline-deterministic"
    p, c = COST_PER_1K_TOKENS[key]
    return round((prompt_tokens / 1000.0) * p + (completion_tokens / 1000.0) * c, 6)


@dataclass
class BudgetGuard:
    monthly_cap_usd: float = 100.0
    per_assessment_cap_usd: float = 20.0
    _monthly_spent: float = 0.0
    _assessment_spent: dict = field(default_factory=dict)

    def check(self, assessment_id: str | None, projected_usd: float) -> None:
        """Raise BudgetExceeded if this call would breach a cap."""
        if self._monthly_spent + projected_usd > self.monthly_cap_usd:
            raise BudgetExceeded(
                f"monthly budget {self.monthly_cap_usd} would be exceeded"
            )
        if assessment_id is not None:
            spent = self._assessment_spent.get(assessment_id, 0.0)
            if spent + projected_usd > self.per_assessment_cap_usd:
                raise BudgetExceeded(
                    f"per-assessment budget {self.per_assessment_cap_usd} would be exceeded"
                )

    def record(self, assessment_id: str | None, actual_usd: float) -> None:
        self._monthly_spent += actual_usd
        if assessment_id is not None:
            self._assessment_spent[assessment_id] = (
                self._assessment_spent.get(assessment_id, 0.0) + actual_usd
            )

    @property
    def monthly_spent(self) -> float:
        return round(self._monthly_spent, 6)

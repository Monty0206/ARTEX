"""Model registry — config-driven, pluggable model definitions.

A model is described by a `ModelSpec` (no model-specific code in the core). The
registry lets you register / enable / disable / replace models at runtime or via
a JSON config file (ARTEX_MODELS_CONFIG), so a new open-weight model can be added
after deployment WITHOUT modifying the core application.

Resolution: for a given role, the enabled spec with the lowest `priority`
(ties broken by registration order) is chosen. If none, the router falls back to
the built-in offline provider.

This module holds NO credentials. A spec references a credential by the *name*
of an environment variable (`api_key_env`); the provider factory reads it at
build time. Nothing secret is stored in config or code.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path

ROLES = ("lead", "research", "coder", "reviewer")
VALID_PROVIDERS = ("offline", "claude", "modal", "openai_compatible")


@dataclass
class ModelSpec:
    key: str                              # unique id for this registration
    provider: str                         # one of VALID_PROVIDERS
    model_id: str                         # model label / identifier
    roles: list[str] = field(default_factory=list)
    endpoint: str | None = None           # may contain ${ENV_VAR} placeholders
    api_key_env: str | None = None        # NAME of env var holding the credential
    inference: dict = field(default_factory=dict)  # temperature, max_tokens, ...
    cost_per_1k: list[float] | None = None  # [prompt_usd, completion_usd]; else estimated
    priority: int = 100                   # lower = preferred for a role
    enabled: bool = True
    notes: str = ""

    def __post_init__(self):
        if self.provider not in VALID_PROVIDERS:
            raise ValueError(
                f"unknown provider '{self.provider}' (valid: {VALID_PROVIDERS})"
            )
        bad = [r for r in self.roles if r not in ROLES]
        if bad:
            raise ValueError(f"unknown role(s) {bad} (valid: {ROLES})")

    def to_status(self) -> dict:
        d = asdict(self)
        # Never leak a key value — only the env var name is present anyway.
        d["credential_configured"] = bool(
            self.api_key_env and os.environ.get(self.api_key_env)
        )
        return d


class ModelRegistry:
    def __init__(self):
        self._specs: dict[str, ModelSpec] = {}

    # ---- mutation -----------------------------------------------------------

    def register(self, spec: ModelSpec, *, replace: bool = False) -> ModelSpec:
        if spec.key in self._specs and not replace:
            raise ValueError(f"model '{spec.key}' already registered (use replace=True)")
        self._specs[spec.key] = spec
        return spec

    def replace(self, spec: ModelSpec) -> ModelSpec:
        return self.register(spec, replace=True)

    def remove(self, key: str) -> None:
        self._specs.pop(key, None)

    def enable(self, key: str) -> None:
        self._require(key).enabled = True

    def disable(self, key: str) -> None:
        self._require(key).enabled = False

    def _require(self, key: str) -> ModelSpec:
        if key not in self._specs:
            raise KeyError(f"no model registered with key '{key}'")
        return self._specs[key]

    # ---- queries ------------------------------------------------------------

    def get(self, key: str) -> ModelSpec | None:
        return self._specs.get(key)

    def all(self) -> list[ModelSpec]:
        return list(self._specs.values())

    def for_role(self, role: str) -> ModelSpec | None:
        candidates = [
            s for s in self._specs.values() if s.enabled and role in s.roles
        ]
        if not candidates:
            return None
        # Stable: lowest priority wins; ties keep registration order.
        indexed = list(enumerate(candidates))
        indexed.sort(key=lambda it: (it[1].priority, it[0]))
        return indexed[0][1]

    # ---- loading ------------------------------------------------------------

    @classmethod
    def from_specs(cls, specs: list[ModelSpec]) -> "ModelRegistry":
        reg = cls()
        for s in specs:
            reg.register(s, replace=True)
        return reg

    @classmethod
    def from_dicts(cls, items: list[dict]) -> "ModelRegistry":
        return cls.from_specs([ModelSpec(**it) for it in items])

    def load_config_file(self, path: str | os.PathLike) -> "ModelRegistry":
        """Merge model definitions from a JSON file. Overrides by key.

        File shape: {"models": [ {ModelSpec fields...}, ... ]}
        """
        data = json.loads(Path(path).read_text())
        for item in data.get("models", []):
            self.register(ModelSpec(**item), replace=True)
        return self


def default_registry(settings) -> ModelRegistry:
    """Built-in defaults derived from settings (backward compatible with Phase 1).

    - An offline spec per role (priority 100) — the always-available fallback.
    - In 'auto' mode, env-configured real models are added (priority 10) so they
      win over offline. A JSON config file (ARTEX_MODELS_CONFIG) is then overlaid
      and can add / replace / disable any of them.
    """
    reg = ModelRegistry()
    for role in ROLES:
        reg.register(
            ModelSpec(
                key=f"offline-{role}",
                provider="offline",
                model_id="offline-deterministic",
                roles=[role],
                priority=100,
                notes="credential-free deterministic fallback",
            )
        )

    if getattr(settings, "ai_mode", "offline") == "auto":
        if settings.anthropic_api_key:
            reg.register(
                ModelSpec(
                    key="claude-lead",
                    provider="claude",
                    model_id=settings.anthropic_model,
                    roles=["lead"],
                    api_key_env="ARTEX_ANTHROPIC_API_KEY",
                    priority=10,
                    inference={"max_tokens": 800, "temperature": 0.2},
                )
            )
        for role, url in (
            ("research", settings.modal_research_url),
            ("coder", settings.modal_coder_url),
            ("reviewer", settings.modal_reviewer_url),
        ):
            if url:
                reg.register(
                    ModelSpec(
                        key=f"modal-{role}",
                        provider="modal",
                        model_id=f"{role}-open-weight",
                        roles=[role],
                        endpoint=url,
                        priority=10,
                        notes="standard open-weight (no abliterated models)",
                    )
                )

    config_path = getattr(settings, "models_config", None)
    if config_path and Path(config_path).exists():
        reg.load_config_file(config_path)

    return reg

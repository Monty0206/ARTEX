"""Tests proving a new model can be registered via configuration WITHOUT
modifying the core application, while preserving budget/offline guarantees.

These tests never touch artex.ai.router / providers source — they only supply
ModelSpec data (objects or a JSON file), which is the whole point.
"""
from __future__ import annotations

import json

from artex.ai.asri import compare
from artex.ai.providers import ProviderBuildError, build_provider
from artex.ai.registry import ModelRegistry, ModelSpec, default_registry
from artex.ai.router import ModelRouter
from artex.config import Settings


# ---- registration via a ModelSpec object ---------------------------------

def test_register_new_model_and_route_to_it():
    settings = Settings(ai_mode="offline")
    router = ModelRouter(settings=settings)

    # A brand-new community model, added purely through configuration.
    router.registry.register(
        ModelSpec(
            key="community-qwen",
            provider="offline",  # offline-type so the test needs no network
            model_id="community-qwen2.5-offline",
            roles=["research"],
            priority=1,  # outranks the default offline-research (priority 100)
        )
    )

    result = router.route("research", "hypothesis about SSRF", context={"evidence": ["x"]})
    assert result.model_key == "community-qwen"
    assert result.response.model == "community-qwen2.5-offline"
    assert result.cost_usd == 0.0  # offline stays free → budget preserved


def test_new_model_participates_in_asri_compare():
    router = ModelRouter(settings=Settings(ai_mode="offline"))
    router.registry.register(
        ModelSpec(
            key="community-qwen",
            provider="offline",
            model_id="community-qwen2.5-offline",
            roles=["research"],
            priority=1,
        )
    )
    c = compare(router, "possible IDOR", evidence=["http#1"])
    research = next(o for o in c.opinions if o.role == "research")
    assert research.model == "community-qwen2.5-offline"


# ---- registration via a JSON config file ----------------------------------

def test_register_model_from_json_config_file(tmp_path):
    cfg = tmp_path / "models.json"
    cfg.write_text(
        json.dumps(
            {
                "models": [
                    {
                        "key": "partner-reviewer",
                        "provider": "offline",
                        "model_id": "partner-reviewer-offline",
                        "roles": ["reviewer"],
                        "priority": 5,
                    }
                ]
            }
        )
    )
    settings = Settings(ai_mode="auto", models_config=str(cfg))
    router = ModelRouter(settings=settings)

    assert router.registry.get("partner-reviewer") is not None
    assert router.resolve_spec("reviewer").key == "partner-reviewer"
    result = router.route("reviewer", "review this finding")
    assert result.response.model == "partner-reviewer-offline"


# ---- enable / disable / replace -------------------------------------------

def test_disable_falls_back_to_next_model():
    router = ModelRouter(settings=Settings(ai_mode="offline"))
    router.registry.register(
        ModelSpec(key="m1", provider="offline", model_id="m1", roles=["coder"], priority=1)
    )
    assert router.resolve_spec("coder").key == "m1"
    router.registry.disable("m1")
    # Falls back to the built-in offline-coder.
    assert router.resolve_spec("coder").key == "offline-coder"
    router.registry.enable("m1")
    assert router.resolve_spec("coder").key == "m1"


def test_replace_model_in_place():
    reg = ModelRegistry()
    reg.register(ModelSpec(key="r", provider="offline", model_id="old", roles=["lead"]))
    reg.replace(ModelSpec(key="r", provider="offline", model_id="new", roles=["lead"]))
    assert reg.get("r").model_id == "new"


def test_priority_resolution_lowest_wins():
    reg = ModelRegistry()
    reg.register(ModelSpec(key="hi", provider="offline", model_id="hi", roles=["lead"], priority=50))
    reg.register(ModelSpec(key="lo", provider="offline", model_id="lo", roles=["lead"], priority=5))
    assert reg.for_role("lead").key == "lo"


# ---- credentials are referenced by env-var NAME, never stored -------------

def test_credentials_not_hardcoded_and_not_leaked():
    spec = ModelSpec(
        key="needs-key",
        provider="claude",
        model_id="claude-fable-5-2",
        roles=["lead"],
        api_key_env="SOME_UNSET_ENV_KEY",
    )
    status = spec.to_status()
    assert status["api_key_env"] == "SOME_UNSET_ENV_KEY"
    assert status["credential_configured"] is False
    assert "api_key" not in status  # no secret value field exists at all


def test_build_provider_without_credential_raises():
    spec = ModelSpec(
        key="needs-key", provider="claude", model_id="x", roles=["lead"],
        api_key_env="SOME_UNSET_ENV_KEY",
    )
    try:
        build_provider(spec)
    except ProviderBuildError:
        return
    raise AssertionError("expected ProviderBuildError for missing credential")


def test_router_falls_back_to_offline_when_provider_unbuildable():
    # openai_compatible model with no endpoint → build fails → offline fallback,
    # pipeline still returns a usable response (never hard-fails).
    router = ModelRouter(settings=Settings(ai_mode="auto"))
    router.registry.register(
        ModelSpec(key="broken", provider="openai_compatible", model_id="x",
                  roles=["research"], priority=1)  # no endpoint
    )
    result = router.route("research", "hypothesis", context={"evidence": ["e"]})
    assert result.response.ok is True
    assert result.response.model == "offline-deterministic"


# ---- default registry stays backward compatible ---------------------------

def test_default_registry_offline_has_all_roles():
    reg = default_registry(Settings(ai_mode="offline"))
    for role in ("lead", "research", "coder", "reviewer"):
        assert reg.for_role(role) is not None
        assert reg.for_role(role).provider == "offline"

# Adding a new AI model (after deployment, no code changes)

ARTEX's AI layer is config-driven. A model is a `ModelSpec` row in a JSON
registry file; the **model router** resolves providers through a **provider
factory**. Adding, enabling, disabling, or replacing a model is a configuration
change — the core application (`artex/ai/router.py`, `artex/ai/providers.py`,
engines, authorization) is never edited.

## The model registry

- **File:** point `ARTEX_MODELS_CONFIG` at a JSON file (see
  `backend/models.example.json`).
- **Shape:** `{ "models": [ { ...ModelSpec fields... } ] }`
- Entries are overlaid on built-in defaults, overriding by `key`.

### ModelSpec fields

| Field | Meaning |
|-------|---------|
| `key` | Unique id for this registration (used to replace/disable). |
| `provider` | `offline` \| `claude` \| `modal` \| `openai_compatible`. |
| `model_id` | Model identifier/label sent to the provider. |
| `roles` | Which ASRI roles it can serve: `lead`/`research`/`coder`/`reviewer`. |
| `endpoint` | Inference URL. May use `${ENV_VAR}` placeholders. |
| `api_key_env` | **Name** of the env var holding the credential (never the value). |
| `inference` | Per-model settings, e.g. `{ "temperature": 0.2, "max_tokens": 1024 }`. |
| `cost_per_1k` | `[prompt_usd, completion_usd]`; omit to use the default estimate. |
| `priority` | Lower wins when multiple models serve a role. |
| `enabled` | `true`/`false` — disable without deleting. |
| `notes` | Free text (shown on the dashboard). |

Credentials are **never** stored in config or code. A spec names an environment
variable; the provider factory reads it at build time. Secret values live only
in the environment.

## Recipe: add a new open-weight model

1. Deploy/obtain an OpenAI-compatible (or Modal) inference endpoint for the
   model. Verify architecture, revision, licence, quantisation, GPU fit, and a
   baseline benchmark first (see `docs/MODEL_POLICY.md` — standard open-weight
   models only; no abliterated models).
2. Add an entry to your `models.json`:
   ```json
   {
     "key": "my-new-model",
     "provider": "openai_compatible",
     "model_id": "My-New-OSS-Model",
     "roles": ["research"],
     "endpoint": "${MY_NEW_MODEL_ENDPOINT}",
     "api_key_env": "MY_NEW_MODEL_API_KEY",
     "inference": { "temperature": 0.3, "max_tokens": 1024 },
     "priority": 5,
     "enabled": true
   }
   ```
3. Set the env vars it references:
   ```bash
   export MY_NEW_MODEL_ENDPOINT=https://...
   export MY_NEW_MODEL_API_KEY=...        # stays in env; never in config
   export ARTEX_MODELS_CONFIG=/abs/path/models.json
   export ARTEX_AI_MODE=auto
   ```
4. Restart the backend. The model now serves its role(s); `GET /ai/models`
   lists it and shows which model each role resolves to.

No core code changes. Proven by `backend/tests/test_registry.py`.

## Enable / disable / replace

- **Disable:** set `"enabled": false` (role falls back to the next model, or the
  offline provider).
- **Replace:** reuse the same `key` with new fields.
- **Swap preference:** change `priority` so a different model wins a role.
- **Runtime (programmatic):** `router.registry.register/replace/enable/disable(...)`.

## Dashboard

The AI Model Intelligence page consumes `GET /ai/models`, which returns:
- `roles` — the model resolved for each role (provider, model_key, model_id, enabled),
- `models` — every registered model with status and `credential_configured`,
- `budget` — caps and month-to-date spend.

## Safety invariants preserved

Adding a model does **not** change the deterministic authorization core, the
budget guard, audit logging, or the evidence-grounding rule. Models only
produce advisory text; the engine decides and executes. Model agreement is never
proof of a vulnerability. Offline mode never makes a network call, and any model
that fails to build or respond falls back to the offline provider.

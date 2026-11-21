# Modal deployments (open-weight ASRI roles)

Three roles run as **standard open-weight** models on Modal with scale-to-zero
(see `docs/MODEL_POLICY.md` — no abliterated models):

| File | Role | Suggested model class |
|------|------|-----------------------|
| `research_model.py` | `research` | standard open-weight instruct (e.g. Qwen3 / Llama-3.x) |
| `coder_model.py` *(copy of research_model, swap MODEL_ID)* | `coder` | Qwen2.5-Coder-Instruct |
| `reviewer_model.py` *(copy, swap MODEL_ID)* | `reviewer` | Qwen reasoning-class |

## Before deploying — verify, then pin
For each model confirm: original architecture, exact revision (commit SHA),
licence, quantisation compatibility, GPU memory need, vLLM compatibility, and a
baseline benchmark. Pin an exact revision; never deploy a moving tag.

## Deploy
```bash
pip install modal && modal token new     # requires YOUR Modal account
ARTEX_RESEARCH_MODEL_ID=<verified> ARTEX_RESEARCH_MODEL_REVISION=<sha> \
  modal deploy infra/modal/research_model.py
```
Set `ARTEX_MODAL_RESEARCH_URL` (and coder/reviewer) in the backend env, then run
with `ARTEX_AI_MODE=auto`. Until then the backend uses the offline provider.

## Isolation guarantees
- No ARTEX credentials mounted into these containers.
- No access to assessment targets; models return text only.
- All authorization/scope/execution stays in the deterministic engine.

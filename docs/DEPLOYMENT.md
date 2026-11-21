# ARTEX Deployment & Cost Control

Target: **under $100 USD / month** infrastructure. This is a hard design
constraint, enforced by budget guards and scale-to-zero inference.

## Components

| Component | Dev | Prod (suggested) |
|-----------|-----|------------------|
| Backend API | `uvicorn` | Container (Fly.io / Render / small VM) |
| Postgres + pgvector | local / Docker | managed small instance (free–$15/mo) |
| Redis | local / Docker | managed small instance (free–$10/mo) |
| Open-weight inference | offline provider | **Modal**, GPU, scale-to-zero |
| Lead reasoning | offline provider | Claude API (pay-per-token) |

## Cost strategy

1. **Scale-to-zero GPUs.** Modal endpoints spin up on demand and idle down to
   zero. No GPU runs continuously. Cold-start latency is accepted for cost.
2. **Right-size models.** Route routine tasks to the smallest capable model;
   escalate to large models only when the router's complexity heuristic fires.
3. **Budget guard.** `artex.ai.usage.BudgetGuard` tracks spend per assessment
   and per month; exceeding the cap raises `BudgetExceeded` before the call.
4. **Token caps.** Per-call max tokens enforced; large contexts summarized.
5. **Prefer offline/cached.** Deterministic checks never call a model.

### Rough monthly envelope (illustrative, verify before relying on it)

- Postgres + Redis (small managed): ~$0–25
- Claude API (lead role, moderate use): ~$10–40
- Modal GPU (scale-to-zero, bursty): ~$10–30
- **These are estimates, not quotes.** Set real caps in `BudgetGuard` and the
  Modal dashboard. Monitor on the Usage/GPU-cost dashboard page.

## Modal setup (open-weight roles)

> Requires a Modal account and `modal token new`. **You must provide this** —
> ARTEX cannot create the account for you.

```bash
pip install modal
modal token new
modal deploy infra/modal/research_model.py   # standard open-weight, see MODEL_POLICY.md
modal deploy infra/modal/coder_model.py
modal deploy infra/modal/reviewer_model.py
```

Each deployment:
- pins an exact model id + revision (verify architecture/license/quant first),
- requests a specific GPU with `scaledown_window` for scale-to-zero,
- exposes a single `/generate` endpoint consumed by `ModalProvider`.

Until Modal is configured, ARTEX runs with the **offline deterministic
provider** so the full pipeline is exercisable and testable.

## Environment variables

See `.env.example`. Secrets (API keys, Modal tokens, DB URLs) are **only** read
from the environment — never committed.

## Required actions from the operator

1. Provide `ANTHROPIC_API_KEY` for the lead role (optional; offline fallback exists).
2. Create a Modal account, run `modal token new`, deploy the three model files.
3. Provision Postgres (with `pgvector`) and Redis; set `DATABASE_URL`, `REDIS_URL`.
4. Review and sign off `docs/MODEL_POLICY.md`.
5. For each assessment, create a signed Authorization record + target allowlist.

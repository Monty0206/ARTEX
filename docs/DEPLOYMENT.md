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

## Direct-egress requirement & environment preflight (real-target assessments)

ARTEX's `LiveHttpBackend` is **SSRF-hardened**: it resolves DNS itself, validates
the IP (blocks private/rebinding), pins the connection, verifies TLS against the
original hostname, re-validates redirects, and connects **directly**
(`trust_env=False`, no proxy). This means a real-target assessment requires an
execution environment with **direct outbound DNS + HTTPS**. ARTEX **never falls
back to a proxy** (that would bypass IP pinning), and this behaviour is unchanged.

**Preflight.** Before a real-target assessment can start, ARTEX runs an
environment preflight (`artex.engines.preflight`) that verifies direct DNS + HTTPS
using the *real* transport against **neutral control hosts** (e.g. cloudflare.com,
example.com, wikipedia.org) — **never the assessment target**. If preflight fails,
the real-target assessment is **refused (HTTP 503)** and does not start.

- Operator check on demand: `GET /ops/preflight` (operator-gated) returns the
  readiness report. It contacts only control hosts.
- `origin="real_target"` requests are gated by preflight; `origin="fixture"`
  (local-server) runs are not.
- A proxy-only environment (like a restricted CI sandbox) reports
  **unsuitable** — this is expected and correct; deploy elsewhere.

### Recommended low-cost direct-egress environment (simplest first)

| Option | Direct egress? | Approx. cost | Notes |
|--------|----------------|--------------|-------|
| Small cloud VM (Hetzner CX22, DO/Linode/Vultr $6, Oracle Always-Free, Fly.io) | Yes (default) | ~$0–6/mo | Simplest; full control; run preflight then assess |
| Your own workstation / on-prem host | Yes (normal DNS) | $0 | Fine for occasional assessments |
| Managed container with **unrestricted** egress | Yes (if not proxy-only) | varies | Confirm it is not proxy-only via `/ops/preflight` |

A plain small VM with default networking already has direct outbound DNS + HTTPS;
no special configuration is needed beyond installing ARTEX.

### Exact deployment steps (small VM)

```bash
# 1. Provision a small Linux VM with direct internet egress (any provider above).
# 2. Install Python 3.11+ and git, then:
git clone <your ARTEX repo> && cd ARTEX/backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head                      # or ARTEX_ENV!=prod to auto-create tables
export ARTEX_OPERATOR_USERNAME=operator ARTEX_OPERATOR_PASSWORD='<strong>'
uvicorn artex.main:app --host 127.0.0.1 --port 8000

# 3. Verify the environment is suitable BEFORE any assessment:
#    (login as operator, then)
curl -s -X POST localhost:8000/operator/login -H 'content-type: application/json' \
  -d '{"username":"operator","password":"<strong>"}'            # -> token
curl -s localhost:8000/ops/preflight -H "authorization: Bearer <token>"
#    Expect {"suitable": true, ...}. If false, you are NOT on a direct-egress host.

# 4. Only when suitable, run the authorized assessment (origin=real_target).
```

Costs: ~$0–6/month for a small VM (several providers have free tiers). No GPU is
required for black-box discovery. Modal/LLM costs apply only to the AI layer,
which black-box discovery does not use.

### Limitations
- The preflight proves *a* control host is reachable; a target-specific network
  block, WAF, or geo-restriction could still prevent reaching the actual target —
  ARTEX will report that honestly at assessment time (zero fabrication).
- Preflight does not bypass the gate: even on a suitable environment, the target
  must be in the authorized scope.
- The SSRF design is intentionally proxy-incompatible. If a deployment can only
  egress via a proxy, that requires a separate, explicitly operator-approved
  change (documented trade-off: reduced IP pinning) — **not** included here.

## Required actions from the operator

1. Provide `ANTHROPIC_API_KEY` for the lead role (optional; offline fallback exists).
2. Create a Modal account, run `modal token new`, deploy the three model files.
3. Provision Postgres (with `pgvector`) and Redis; set `DATABASE_URL`, `REDIS_URL`.
4. Review and sign off `docs/MODEL_POLICY.md`.
5. For each assessment, create a signed Authorization record + target allowlist.

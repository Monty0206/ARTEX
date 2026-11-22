# ARTEX — AI Security Research Intelligence Platform

ARTEX is an **authorized** application-security assessment platform that combines
deterministic security tooling with a multi-model AI reasoning layer (ASRI —
ARTEX Security Research Intelligence).

> **Authorized use only.** ARTEX is built for security assessments you are
> explicitly permitted to run. Every assessment is bound to an auditable
> authorization record and a target allowlist. The execution engine enforces
> scope and safety deterministically — no AI model can widen scope, bypass
> authorization, or trigger a test outside the approved target set.

## Status

Phase 1 (foundation) is implemented and tested:

- FastAPI backend with config, DB models, and schemas
- **Deterministic authorization & scope-enforcement core** (`artex.authorization`)
- **ASRI multi-model layer**: config-driven **model registry** (add / enable /
  disable / replace models without code changes), provider factory, model
  router, and the cross-model comparison engine (agreement / disagreement /
  unsupported assumptions / missing evidence / additional tests)
- Pluggable AI providers (Claude API, Modal-hosted open-weight models) with a
  deterministic offline provider so the system runs and is testable with **no**
  external credentials
- Test suite (`backend/tests`)

**Phase 2 (Public Attack-Surface Discovery)** is implemented and tested: a
working discovery engine (DNS → ports → HTTP fingerprint → TLS → API docs →
sensitive files) over an injectable probe backend, every probe gated by the
authorization core, rate-limited, audited, evidence-recorded, and ASRI-analyzed.
See `docs/DISCOVERY.md`.

**Phase 5 (Controlled-validation gate + evidence)** is implemented and tested,
including the security-hardening layer: **server-side operator authentication**
(single designated operator; identity derived server-side, fail-closed),
**secured operator REST endpoints**, and **Alembic migrations** (clean install +
existing-DB upgrade + rollback). The gate supports operator-granted controlled
writes against approved, isolated, non-production test environments only
(production is read-only; fail-closed on ambiguity), with deterministic evidence
redaction and a write ledger. See `docs/SECURITY.md`,
`docs/adr/ADR-0009-controlled-validation-gate.md`, `docs/PHASE5_SPEC.md`,
`docs/MIGRATIONS.md`.

**Phase 6 (Unauthorized-exposure detection)** is implemented and tested: real
source-to-handler access-control analysis (AST, FastAPI/Flask) detecting missing
auth, BFLA, BOLA/IDOR, mass assignment and excessive exposure with exact
file:line; exposure-path reconstruction; runtime verification with controlled
personas (read-only by default, writes still through the Phase 5 gate); and a
sanitized company demonstration report (JSON + HTML). See
`docs/ACCESS_CONTROL.md`.

**Black-box discovery (no source upload):** the operator supplies an authorized
URL and ARTEX independently discovers the externally observable architecture
(crawl, JS/API extraction, OpenAPI/GraphQL, auth observation, fingerprint,
provenance graph) — every fetch through the gate-guarded SSRF-hardened backend,
operator-initiated and audited. See `docs/BLACKBOX.md`.

**Phase 7 (Real-world application intelligence)** is in progress: multi-framework
source parsers (Python AST + Express/Go structural; Java/PHP detected-not-parsed),
an **autonomous orchestrator** that chains discovery → source analysis →
prioritization → operator-approved validation → report (the deterministic gate
stays the final authority), and reporting that clearly separates **real-target**
from **fixture** findings. No external target has been contacted. See
`docs/PHASE7.md`.

Remaining work (retesting automation, Next.js dashboard, more framework parsers)
is tracked in `docs/CHECKLIST.md`.

## Quickstart (backend, no credentials needed)

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q                 # runs against SQLite + offline AI provider
uvicorn artex.main:app --reload
# open http://127.0.0.1:8000/docs
```

## Key documents

- `docs/ARCHITECTURE.md` — system architecture and module boundaries
- `docs/BLACKBOX.md` — black-box application discovery from an authorized URL (no source upload)
- `docs/PHASE7.md` — Phase 7 multi-framework intelligence & autonomous orchestrator (stage status)
- `docs/ACCESS_CONTROL.md` — Phase 6 unauthorized-exposure detection & demonstration
- `docs/SECURITY.md` — operator authentication model + privileged-endpoint controls
- `docs/MIGRATIONS.md` — Alembic migrations, upgrade and backup/rollback procedures
- `docs/DISCOVERY.md` — Phase 2 public attack-surface discovery engine & API
- `docs/ADD_A_MODEL.md` — how to add/enable/replace an AI model via config, no code changes
- `docs/MODEL_POLICY.md` — AI model policy, incl. the abliterated-model decision
- `docs/DEPLOYMENT.md` — deployment, Modal, cost control (< $100/mo target)
- `docs/CHECKLIST.md` — phase-by-phase implementation checklist
- `docs/DECISIONS.md` — architectural decision log

## Safety posture (summary)

- Authorization record required before any assessment can run.
- Target allowlist (domains / IPs / CIDRs) enforced deterministically.
- AI models **propose**; the deterministic engine **decides** and **executes**.
- No destructive actions, no real customer-data extraction, synthetic test data only.
- Full audit logging and evidence integrity.

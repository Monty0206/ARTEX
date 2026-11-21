# ARTEX Architecture

## Overview

```
                        ┌──────────────────────────────┐
                        │  Frontend (Next.js / TS)      │
                        │  Security Ops Dashboard        │
                        └───────────────┬───────────────┘
                                        │ REST/JSON
                        ┌───────────────▼───────────────┐
                        │  Backend API (FastAPI)         │
                        │  auth · assessments · scope    │
                        └───────┬───────────────┬────────┘
                                │               │
             ┌──────────────────▼───┐   ┌───────▼───────────────────┐
             │ Deterministic core   │   │ ASRI AI layer             │
             │ authorization/scope  │   │ router · providers · asri │
             │ engines (A–H)        │   │ (lead/research/coder/rev) │
             │ evidence · audit     │   └───────┬───────────────────┘
             └──────────┬───────────┘           │
                        │                        │ inference
        ┌───────────────▼────────┐   ┌───────────▼───────────────┐
        │ PostgreSQL + pgvector  │   │ Modal (vLLM, scale-to-zero)│
        │ Redis (queue/cache)    │   │ open-weight model endpoints│
        └────────────────────────┘   └────────────────────────────┘
```

## Trust boundary (the central invariant)

**AI models propose. The deterministic engine decides and executes.**

- The ASRI layer can *emit text*: hypotheses, rankings, explanations, proposed
  tests, proposed patches.
- It can **never** cause a network request against a target, widen scope, or
  mark a finding "verified". Those actions flow exclusively through
  `artex.authorization` + `artex.engines`, which validate every action against
  the assessment's authorization record and target allowlist.

## Backend modules

| Module | Responsibility |
|--------|----------------|
| `artex.config` | Settings via env vars (pydantic-settings). No secrets in code. |
| `artex.db` | SQLAlchemy engine/session. SQLite for dev/test, Postgres for prod. |
| `artex.models` | ORM: Assessment, Authorization, Target, Asset, Finding, Evidence, AuditEvent, ModelCall. |
| `artex.schemas` | Pydantic request/response models. |
| `artex.authorization` | **Deterministic scope & authorization enforcement.** The safety core (incl. the ADR-0009 controlled-write gate). |
| `artex.audit` | Append-only audit logging. |
| `artex.auth` | **Operator authentication** — server-side sessions, PBKDF2 passwords, `require_operator` dependency (fail-closed). |
| `artex.evidence.redaction` | Deterministic redaction of secrets/PII before evidence is persisted. |
| `artex.engines.validation` | Controlled-write service: re-validates every write via the gate, writes the ledger, captures redacted evidence. |
| `artex.engines.accesscontrol` | Phase 6: static (AST) source-to-handler access-control analysis, deterministic checks (BFLA/BOLA/missing-auth/…), exposure-path reconstruction, runtime persona verification, and the demonstration report. |
| `artex.api.accesscontrol` | Operator-gated access-control analysis + demonstration-report endpoints. |
| `artex.api.operator` | Operator-only REST endpoints (environments, resources, grant, confirm); identity derived server-side. |
| `artex.ai.providers` | Provider interface + Offline/Claude/Modal implementations. |
| `artex.ai.router` | Task→model routing, failure/timeout handling, usage capture. |
| `artex.ai.asri` | Cross-model comparison: agreement/disagreement/assumptions/gaps. |
| `artex.ai.prompts` | Role system prompts (authorized-security framing). |
| `artex.ai.usage` | Token & GPU-cost accounting. |
| `artex.engines.base` | Engine interface + finding/evidence contracts. |
| `artex.engines.*` | A: Public Surface · B: Private API · C: Entry-Point · D: AuthZ/AuthN · E: Vulnerability · F: Exposure-Path · G: Remediation · H: Retest. |
| `artex.api.*` | Routers: health, assessments, scope, ai, findings. |

## Engines (A–H)

Each engine implements `artex.engines.base.Engine`:
- `name`, `phase`
- `plan(assessment) -> list[ProposedAction]` — may consult ASRI
- `execute(action, ctx) -> list[Finding]` — **only** via authorized actions
- every `Finding` carries `evidence_refs` and a `confidence` classification
  (`discovered | reachable | exposed | verified | unknown`).

Engines never execute an action the authorization core rejects.

## Data model (core)

- **Assessment** 1—1 **Authorization** (who approved, when, scope hash, expiry)
- **Assessment** 1—N **Target** (domain / ip / cidr, each on the allowlist)
- **Assessment** 1—N **Asset** (discovered) 1—N **Finding** 1—N **Evidence**
- **ModelCall** logs every AI invocation (role, model, tokens, latency, cost)
- **AuditEvent** append-only record of every authorization decision & execution

## AI request lifecycle

1. Engine builds a task with evidence context.
2. `router.route(task)` selects role/model, applies budget guard.
3. Provider returns structured output + usage.
4. `usage` records tokens/cost; `ModelCall` persisted.
5. For multi-model tasks, `asri.compare()` runs N roles and diffs conclusions.
6. Output is advisory input to the engine — never an execution authorization.

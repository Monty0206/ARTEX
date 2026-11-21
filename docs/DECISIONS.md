# ARTEX Architectural Decision Log

## ADR-0001 — AI proposes, engine decides (trust boundary)
**Decision:** No AI output can authorize, widen scope, or execute an action.
Authorization and execution are deterministic (`artex.authorization`,
`artex.engines`). **Rationale:** safety and auditability; a probabilistic model
must never be in the security-critical control path.

## ADR-0002 — No abliterated / safety-stripped models
**Decision:** ARTEX will not source, verify, deploy, or route to abliterated
models. The `research` role uses standard open-weight instruct models.
**Rationale:** see `docs/MODEL_POLICY.md` §2. Abliteration removes safety from a
general-purpose model; the platform's isolation controls do not constrain model
*output*. Functional goal (independent hypotheses, cross-model disagreement) is
met by architectural model diversity, not by uncensoring. Over-refusal on
legitimate tasks is addressed with prompt/context design.

## ADR-0003 — Offline deterministic AI provider as default
**Decision:** Ship an `OfflineProvider` that produces deterministic structured
output with no external calls. **Rationale:** the full pipeline must be
runnable and testable with zero credentials and zero cost; real providers are
drop-in replacements.

## ADR-0004 — SQLite for dev/test, Postgres+pgvector for prod
**Decision:** Same SQLAlchemy models both ways; `DATABASE_URL` switches.
**Rationale:** frictionless local/test; production-grade vector search in prod.

## ADR-0005 — Scale-to-zero GPU inference via Modal, hard budget guard
**Decision:** Open-weight models run on Modal with scale-to-zero; a
`BudgetGuard` enforces per-assessment and monthly caps before each call.
**Rationale:** the < $100/mo constraint is real; no GPU runs continuously.

## ADR-0006 — Every finding carries evidence refs + confidence
**Decision:** A `Finding` without `evidence_refs` cannot be `verified`.
**Rationale:** no vulnerability is claimed from AI suspicion alone.

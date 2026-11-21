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

## ADR-0007 — Config-driven model registry + provider factory
**Decision:** AI models are defined as `ModelSpec` data in a registry (JSON file
via `ARTEX_MODELS_CONFIG`, or runtime registration), resolved to providers by a
factory keyed on provider type. Adding/enabling/disabling/replacing a model is a
configuration change; the core is not edited. Credentials are referenced by
env-var **name**, never stored in config or code. **Rationale:** future-proof
modularity — new open-weight models can be added post-deployment without
rebuilding the platform. Enforced by `tests/test_registry.py`. Preserves the
authorization core, budget guard, audit logging, and evidence-grounding rule
unchanged.

## ADR-0009 — Controlled-validation authorization gate (Phase 5) — PROPOSED
**Status:** proposed, awaiting approval (no code written; `authorization.py`
unmodified). **Decision:** replace the blanket mutating-action denial with
mutation *allow-by-exception* — additional deny-by-default gates (explicit human
`allow_controlled_writes` grant + an approved, isolated, **non-production
TestEnvironment** + an ARTEX-created disposable test resource in it +
reversibility/safety classifier + test-credential isolation) layered on top of
the unchanged scope and intensity controls. All grants, approvals,
classifications, and a fresh per-assessment confirmation are set only by the
single authenticated operator account (recorded with identity + timestamp);
AI/engines can never set them. Production environments are read-only by
classification; ambiguous/unclassified environments fail closed. Adds evidence capture with
deterministic redaction, integrity hashes, provenance, and a write ledger.
Non-mutating actions keep the exact current path, so Phase 1/2 behaviour and all
54 existing tests are unchanged. **Full ADR:**
`docs/adr/ADR-0009-controlled-validation-gate.md`. **Spec:** `docs/PHASE5_SPEC.md`.

## ADR-0008 — Discovery via an injectable probe backend
**Decision:** The Phase-2 discovery engine depends on a `ProbeBackend` protocol,
not a concrete network library. `LiveProbeBackend` (stdlib sockets/ssl + httpx)
runs real probes; `SyntheticProbeBackend` serves canned data for deterministic
tests and local synthetic targets. **Rationale:** real network scans are
non-deterministic and unsafe to run in CI; the seam makes the full engine
(gating, rate limits, classification, evidence, persistence) testable offline
while the same code path runs live for operators. Every probe is still gated by
the deterministic `authorize()` core and audited — the backend only performs an
action after an allow decision. Sensitive-file checks record metadata only; the
private body is never downloaded (evidence-grounding + data-minimization).

## ADR-0006 — Every finding carries evidence refs + confidence
**Decision:** A `Finding` without `evidence_refs` cannot be `verified`.
**Rationale:** no vulnerability is claimed from AI suspicion alone.

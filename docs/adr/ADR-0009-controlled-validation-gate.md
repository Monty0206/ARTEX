# ADR-0009 — Controlled-validation authorization gate (Phase 5)

- **Status:** Proposed (awaiting approval — no code written)
- **Date:** 2026-11-21
- **Supersedes:** the blanket mutating-action denial in `authorization.py` check #1
- **Related:** ADR-0001 (AI proposes, engine decides), ADR-0006 (evidence + confidence),
  ADR-0008 (injectable probe backend)
- **Full spec:** `docs/PHASE5_SPEC.md`

## Context

The Phase 1 gate denies **every** mutating action unconditionally
(`authorization.py`, check #1: `if action.mutating: deny`). That was correct
while only read-only discovery existed. Phase 5 introduces authorized
**validation**, which has two capabilities:

- **Read-validation** (authN/authZ probing, cross-account *read* with test
  accounts, data-exposure checks). This is **already permitted** by the gate at
  `intensity=validated` when `mutating=False` — no change needed.
- **Controlled-write validation** (create/modify a *disposable test record* to
  prove broken object/function-level authorization, confirm write access). This
  is currently **blanket-blocked** and must be unblocked **without** weakening
  target-scope or intensity controls.

## Decision

Replace "mutation is never allowed" with **mutation allow-by-exception**:
additional deny-by-default allowlists layered on top of the existing scope
allowlist. A mutating action is authorized **only if every** condition holds:

1. All existing gate checks pass unchanged — in scope, intensity ≤ grant, auth
   active/unexpired, intensity not forbidden.
2. `action.intensity == "validated"` (exactly — not merely ≤).
3. The Authorization record carries an explicit grant
   **`allow_controlled_writes == True`** (new field, default **False**), set by
   **the single authenticated operator account**, recorded with the operator's
   identity and a timestamp (`granted_by == operator_id`, `granted_at`).
4. **A fresh, per-assessment controlled-write confirmation exists**, created by
   the operator for *this* assessment (`confirmed_by == operator_id`,
   `confirmed_at`, `assessment_id` match, `active`). This is required **before
   the first controlled write in each assessment** and is not reusable across
   assessments.
5. **The target maps to an approved, isolated, NON-PRODUCTION `TestEnvironment`,**
   approved by the operator. The environment must be `approved == True`
   (`approved_by == operator_id`, `approved_at` recorded), `isolated == True`, and
   `classification == "non_production"`. A **production** environment is
   **read-only** — writes are denied even if the resource is labelled disposable.
   If the environment **cannot be reliably classified** (unclassified, or the
   target maps to no approved environment), the write is **denied** (fail closed).
6. `action.test_resource_id` resolves to an **active, disposable** `TestResource`
   with **`origin == "artex_created"`** (default policy — `operator_declared`
   resources are **not** eligible write targets), belonging to that same approved
   environment, whose `scope_target` is **in target scope**.
7. The action is **reversible** and passes the deterministic safety classifier
   (no delete/drop/truncate outside cleanup; `write_batch_size ≤ 1`; within
   `write_quota`).
8. `action.credential_ref` is one of the Authorization's **authorized test
   accounts** (credential isolation).

The operator confirmation, environment approval, classification, isolation, and
test-resource scope are **re-verified on every write** (the gate is stateless and
called before each action — no caching, no trust carried between actions). The
gate stays **pure, deterministic, side-effect-free, and deny-by-default**.
Environment approval, classification, isolation, the controlled-write grant, and
the per-assessment confirmation are set **only** by the single authenticated
operator account through the API; **AI agents and automated engines can never
grant or modify them**. ASRI may only *propose* a validation action. Non-mutating
actions follow the **identical** path they do today, so Phase 1/2 behaviour is
byte-for-byte unchanged.

## Consequences

**Positive**
- Levels 2b (controlled writes) and 3 (evidence demonstration) become possible
  under strict, auditable, human-granted control.
- Scope and intensity controls are **extended, never relaxed** — two new
  deny-by-default dimensions (write grant, test-resource allowlist) are *added*.
- Every controlled write is attributable to a specific test resource and a
  specific authorization, and is recorded in an append-only ledger + audit log.

**Negative / costs**
- New data model (TestResource, WriteLedger), new Authorization fields, new
  evidence fields, and a redaction pipeline.
- `authorize()` grows a second branch; more test surface (positive + negative
  per condition).
- Writes are confined to **ARTEX-created disposable resources inside an
  approved, isolated, non-production environment**. Production targets are
  read-only **by environment classification**, independent of any per-resource
  label. Ambiguous/unclassified environments **fail closed** (deny). The residual
  trust is the human **approval + isolation + non-production classification of
  the environment**, which is recorded in the WriteLedger and fully attributable.
  `operator_declared` resources are read-only under the default policy.

**Compatibility invariant (must hold)**
- An ungranted mutating action (default authorization, no test resource) must
  **still be denied with a reason containing the substring `"mutating"`**, so
  `test_authorization.py::test_denies_mutating_action_always` and all other
  existing tests pass unmodified.

## Rejected alternatives

- **Remove the mutating guard / allow writes at `safe`.** Rejected: weakens the
  boundary; a single missing check would permit uncontrolled writes.
- **Let the engine/AI flag an action "safe to write".** Rejected: violates
  ADR-0001; the model must never be in the control path.
- **Infer test-vs-production automatically.** Rejected as unsound; replaced by an
  explicit human-curated allowlist (deny everything else).

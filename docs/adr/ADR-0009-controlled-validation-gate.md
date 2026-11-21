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

Replace "mutation is never allowed" with **mutation allow-by-exception**: a
second deny-by-default allowlist layered on top of the existing scope allowlist.
A mutating action is authorized **only if every** condition holds:

1. All existing gate checks pass unchanged — in scope, intensity ≤ grant, auth
   active/unexpired, intensity not forbidden.
2. `action.intensity == "validated"` (exactly — not merely ≤).
3. The Authorization record carries an explicit human grant
   **`allow_controlled_writes == True`** (new field, default **False**).
4. `action.test_resource_id` resolves to an **active, disposable** `TestResource`
   on the assessment's **test-resource allowlist**, whose identifier is itself
   **in target scope**.
5. The action is **reversible** and passes the deterministic safety classifier
   (no delete/drop/truncate outside cleanup; `write_batch_size ≤ 1`; within
   `write_quota`).
6. `action.credential_ref` is one of the Authorization's **authorized test
   accounts** (credential isolation).

The gate stays **pure, deterministic, side-effect-free, and deny-by-default**.
AI (ASRI) may *propose* a validation action but has no path to set any grant —
grants are written only by a human principal through the authorize API.
Non-mutating actions follow the **identical** path they do today, so Phase 1/2
behaviour is byte-for-byte unchanged.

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
- ARTEX cannot *intrinsically* tell a "production" record from a "test" record;
  the guarantee that production data is never modified rests on the
  **test-resource allowlist** (human-attested disposable/synthetic resources +
  ARTEX-created resources) plus reversibility. This trust assumption is stated
  explicitly in the threat model.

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

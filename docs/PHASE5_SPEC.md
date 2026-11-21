# Phase 5 — Controlled Validation & Evidence: Technical Specification

> **Implementation status (core implemented):** the authorization-gate extension,
> data model (`TestEnvironment`, `TestResource`, `WriteLedger`, Authorization +
> Evidence columns), the deterministic redactor, and the `ControlledWriteService`
> (every write re-validated by the gate) are implemented and tested — 100 tests
> pass (54 prior preserved + 46 new). **Not yet built:** operator *authentication*
> binding, REST endpoints for operator actions, the write-proposal-generating
> validation engines (D/E/F), and Alembic migrations. See `docs/CHECKLIST.md`.

Companion to **ADR-0009**. This document specifies the gate extension, data
model, decision flow, evidence/redaction design, threat model, test plan, and
edge cases. **No code is written until this is approved.** `authorization.py`
is not modified during the design phase.

Design principles (non-negotiable):
- **Additive, deny-by-default.** Phase 5 only *adds* checks. No existing check is
  removed or loosened.
- **AI proposes, gate decides** (ADR-0001). No AI output can set a grant or
  authorize a write.
- **Pure gate.** `authorize()` stays deterministic and side-effect-free; all new
  inputs are passed in, all persistence happens in engines/API.
- **Phase 1/2 unchanged.** Non-mutating actions take the exact current path.

---

## 1. Capabilities (two separate, independently granted)

| Capability | Intensity | Mutating | Extra grant required | Status today |
|------------|-----------|----------|----------------------|--------------|
| **Read-validation** | `validated` | no | none (beyond `validated` grant) | ✅ already allowed by gate |
| **Controlled-write validation** | `validated` | yes | `allow_controlled_writes=True` **and** an approved isolated **non-production `TestEnvironment`** **and** an ARTEX-created disposable `TestResource` in it **and** a test-account credential | ⛔ blocked today → unblocked by this spec |

Read-validation needs **no gate change** — it is unblocked the moment an
assessment is authorized at `intensity=validated`. This spec focuses on the
controlled-write path and the evidence layer that both capabilities feed.

---

## 2. Data model changes

### 2.1 `Authorization` (extend existing ORM `models.Authorization`)

New columns (all default to the safe/empty value):

| Column | Type | Default | Meaning |
|--------|------|---------|---------|
| `operator_id` | str | — | The **single authenticated operator account** that owns this authorization. All approvals/grants/confirmations must match it. |
| `allow_controlled_writes` | bool | **False** | Operator grant enabling the controlled-write path. |
| `granted_by` | str | `""` | Operator who set the grant (must equal `operator_id`). |
| `granted_at` | datetime | null | When the grant was given. |
| `write_quota` | int | **0** | Max controlled writes permitted for the whole assessment. |
| `writes_used` | int | 0 | Counter (incremented by the WriteLedger, read by the gate caller). |
| `test_accounts` | JSON | `[]` | List of **credential reference names** (env-var/vault keys), never secret values. |
| `test_resource_scope_hash` | str | `""` | SHA-256 of the canonical test-resource allowlist (tamper-evidence). |
| `cw_confirmation` | JSON | null | **Fresh per-assessment confirmation** required before the first controlled write: `{confirmed_by, confirmed_at, nonce, assessment_id, active}`. `confirmed_by` must equal `operator_id`; not reusable across assessments. |

`AuthorizationRecord` (the runtime value object in `authorization.py`) gains the
mirror read-only fields: `operator_id: str`, `assessment_id: str`,
`allow_controlled_writes: bool = False`,
`granted_by: str = ""`, `write_quota: int = 0`, `writes_used: int = 0`,
`test_accounts: tuple[str,...] = ()`, and `cw_confirmation: ConfirmationRef | None = None`
(carrying `confirmed_by`, `confirmed_at`, `assessment_id`, `active`).

### 2.2 `TestEnvironment` (new table + runtime `TestEnvironmentRef`)

**The precondition for any controlled write.** Writes are permitted only against
an explicitly approved, isolated, non-production environment. This is the primary
production-data protection control (stronger than per-resource labelling).

| Column | Type | Default | Meaning |
|--------|------|---------|---------|
| `id` | str (uuid) | — | PK; the **environment identity** recorded in the ledger |
| `assessment_id` | FK | — | Owning assessment |
| `name` | str | — | Human label (e.g. "staging-eu") |
| `classification` | str | **`unclassified`** | `non_production` \| `production` \| `unclassified` |
| `isolated` | bool | **False** | Attested isolated from production systems/data |
| `approved` | bool | **False** | Operator-approved for controlled writes |
| `approved_by` | str | `""` | Operator who approved it — must equal the authorization's `operator_id` (attribution) |
| `approved_at` | datetime | null | When the operator approved/classified it |
| `approval_details` | JSON | `{}` | Operator-supplied approval context (classification rationale, isolation attestation) |
| `scope_targets` | JSON | `[]` | Hosts/URLs belonging to this environment; **must be a subset of the authorized scope** |
| `status` | str | `active` | `active` \| `revoked` |
| `created_at` / `note` | — | — | provenance |

**Write eligibility:** a target is write-eligible only if it maps (via
`scope_targets`) to an environment that is `approved=True`, `isolated=True`, and
`classification="non_production"`. `production` ⇒ read-only. `unclassified` or
"maps to no approved environment" ⇒ **deny (fail closed)**. Only a human may set
`approved`, `classification`, or `isolated`; ASRI/engines cannot.

Runtime `TestEnvironmentRef(id, classification, isolated, approved, scope_targets,
status)` is passed into the gate (gate stays pure — no DB access in `authorize()`).

### 2.3 `TestResource` (new table + runtime `TestResourceRef`)

The disposable test-resource allowlist, **scoped to a TestEnvironment**. Writes
are permitted **only** to resources listed here **and** only when their
environment is write-eligible (§2.2).

| Column | Type | Meaning |
|--------|------|---------|
| `id` | str (uuid) | PK |
| `assessment_id` | FK | Owning assessment |
| `environment_id` | FK | **Required** — the TestEnvironment this resource lives in |
| `kind` | str | `record` \| `object` \| `account` \| `file` |
| `identifier` | str | Stable handle, e.g. `https://api.staging.example.com/orders/{test_id}` |
| `scope_target` | str | Host/URL used for the in-scope check (must match target allowlist) |
| `origin` | str | **`artex_created`** (default/required for writes) \| `operator_declared` |
| `disposable` | bool | Must be **True** to be writable |
| `status` | str | `active` \| `cleaned_up` \| `revoked` |
| `attested_by` | str | Operator who declared it (for `operator_declared`) |
| `created_at` / `note` | — | provenance |

**Default policy:** only `origin == "artex_created"` resources are eligible write
targets. `operator_declared` resources may be **registered and read**, but are
**not** writable under the default policy (they are read-only). Enabling writes to
`operator_declared` resources is out of scope for Phase 5 and would require a
separate, explicitly-named non-default policy flag and its own ADR.

Runtime `TestResourceRef(id, environment_id, identifier, scope_target, origin,
disposable, status)` is passed into the gate.

### 2.4 `WriteLedger` (new table)

Append-only record of every controlled write *attempted* and its reversal state
— the attribution + reversibility backbone. Records the full authorization
context (req. 8).

| Column | Type | Meaning |
|--------|------|---------|
| `id` | str | PK (also the `action_id`, used for idempotency/dedupe) |
| `assessment_id` / `authorization_id` | FK | attribution |
| `environment_id` | FK | **required** — the environment identity the write targeted |
| `environment_classification` | str | snapshot at write time (`non_production`) |
| `test_resource_id` | FK | **required** — every write maps to a test resource |
| `authorization_grant` | bool | `allow_controlled_writes` at write time |
| `operator_id` | str | the authorized operator account under which the write occurred |
| `granted_by` / `env_approved_by` | str | operator attribution for the grant and the environment approval (both == `operator_id`) |
| `confirmed_by` / `confirmed_at` | str / datetime | the fresh per-assessment confirmation in force at write time |
| `engine` / `actor` | str | who performed it |
| `operation` | str | `create` \| `update` \| `cleanup` (no `delete` outside cleanup) |
| `decision` | str | `allow` \| `deny` (mirrors the gate Decision) |
| `reversible` | bool | classifier verdict |
| `rollback_status` | str | `not_needed` \| `pending` \| `done` \| `failed` |
| `before_ref` / `after_ref` | JSON | redacted state refs for reversal/evidence |
| `created_at` | — | timestamp |

### 2.5 `Evidence` (extend existing ORM `models.Evidence`)

| New column | Type | Meaning |
|------------|------|---------|
| `redacted` | bool | True once the deterministic redactor has run |
| `original_sha256` | str | SHA-256 of the **pre-redaction** material (computed in memory; raw discarded) |
| `provenance` | JSON | `{engine, actor, authorization_id, assessment_id, action_id, test_resource_id, tool, observed_at, chain_prev_sha256}` |

New evidence `kind` values: `http_exchange`, `impact_statement`,
`test_resource_ref`. Existing kinds (`dns`, `http_fingerprint`, `tls`,
`api_doc`, `sensitive_file`, `asri_analysis`) are unchanged.

### 2.6 `Action` (extend runtime dataclass in `authorization.py`)

| New field | Type | Default | Meaning |
|-----------|------|---------|---------|
| `test_resource_id` | str \| None | None | Which test resource this write targets |
| `operation` | str | `"read"` | `read`\|`create`\|`update`\|`cleanup` |
| `write_batch_size` | int | 1 | >1 ⇒ bulk ⇒ denied |
| `credential_ref` | str \| None | None | Name of the test credential used |
| `reversible` | bool | False | Engine's claim; gate still requires it True for writes |

`mutating` already exists. **Defaults keep every existing `Action(...)`
construction behaving exactly as today** (read, non-mutating, batch 1).

---

## 3. Authorization decision flow

Deny-by-default. Steps 1–4 and the non-mutating allow are **identical to the
current gate**; only the mutating branch is new.

```
authorize(action, auth, scope, test_resources, now):
    checks = {}

    # (A) Intensity valid & not forbidden         [UNCHANGED]
    requested = parse_intensity(action.intensity)        # ValueError => deny (forbidden/unknown)

    # (B) Authorization present/active/not expired [UNCHANGED]
    if auth is None or auth.status not in {authorized, running}: deny
    if auth.expires_at and now >= auth.expires_at: deny

    # (C) Intensity within grant                   [UNCHANGED]
    if requested > parse_intensity(auth.intensity): deny

    # (D) Target in scope                           [UNCHANGED]
    matched = in_scope(action.target, scope)
    if matched is None: deny

    # (E) NON-MUTATING  -> ALLOW                    [UNCHANGED PATH = Phase 1/2]
    if not action.mutating:
        return Decision(allow, "authorized", matched_scope=matched, checks=...)

    # (F) CONTROLLED-WRITE PATH                      [NEW — all must hold]
    #    Reason strings in this block always contain the word "mutating"
    #    so existing tests that assert `"mutating" in reason` stay green.
    if requested != Intensity.validated:
        deny("mutating action requires 'validated' intensity")
    if not auth.allow_controlled_writes:
        deny("mutating action requires controlled-write authorization")
    if auth.granted_by != auth.operator_id:
        deny("mutating action: controlled-write grant not by the authorized operator")

    # (F.0) FRESH PER-ASSESSMENT OPERATOR CONFIRMATION (required before 1st write)
    c = auth.cw_confirmation
    if c is None or not c.active \
            or c.confirmed_by != auth.operator_id \
            or c.assessment_id != auth.assessment_id:
        deny("mutating action requires fresh operator confirmation for this assessment")

    # (F.1) ENVIRONMENT GATE — re-verified on EVERY write (fail closed)
    env = map_target_to_environment(action.target, test_environments)   # by scope_targets
    if env is None or env.status != "active":
        deny("mutating action: target maps to no approved test environment")
    if env.classification == "production":
        deny("mutating action: production environment is read-only")
    if env.classification != "non_production":                 # unclassified/unknown
        deny("mutating action: environment could not be reliably classified")
    if not env.isolated:
        deny("mutating action: environment is not attested isolated")
    if not env.approved or env.approved_by != auth.operator_id:
        deny("mutating action: environment not approved by the authorized operator")

    # (F.2) SAFETY CLASSIFIER
    if action.operation in DESTRUCTIVE_OPS:            # delete/drop/truncate/...
        deny("mutating action uses a destructive operation")      # cleanup handled separately
    if action.write_batch_size > 1:
        deny("mutating action is bulk (batch > 1)")
    if auth.writes_used >= auth.write_quota:
        deny("mutating action exceeds write quota")
    if not action.reversible:
        deny("mutating action is not reversible")

    # (F.3) TEST RESOURCE — must be ARTEX-created, disposable, in THIS environment
    tr = resolve(action.test_resource_id, test_resources)
    if tr is None or not tr.disposable or tr.status != "active":
        deny("mutating action lacks a valid disposable test resource")
    if tr.origin != "artex_created":                           # default policy
        deny("mutating action: test resource is not ARTEX-created")
    if tr.environment_id != env.id:
        deny("mutating action: test resource not in the approved environment")
    if in_scope(tr.scope_target, scope) is None:
        deny("mutating action: test resource not in target scope")

    # (F.4) CREDENTIAL ISOLATION
    if action.credential_ref not in auth.test_accounts:
        deny("mutating action: credential not in authorized test accounts")

    return Decision(allow, "authorized controlled write",
                    matched_scope=matched, matched_test_resource=tr,
                    matched_environment=env, checks=...)
```

`Decision` gains `matched_test_resource`, `matched_environment`, and new `checks`
keys: `controlled_write_granted`, `grant_by_operator`,
`operator_confirmation_fresh`, `intensity_is_validated`, `environment_approved`,
`environment_approved_by_operator`, `environment_isolated`,
`environment_non_production`, `resource_artex_created`, `resource_in_environment`,
`test_resource_in_scope`, `reversible_ok`, `not_bulk`, `within_quota`,
`credential_isolated`.

`map_target_to_environment` matches `action.target` against each environment's
`scope_targets` using the **same** deterministic `in_scope` logic, and returns a
single environment only if exactly one approved environment claims the target
(ambiguous multi-match ⇒ None ⇒ deny, fail closed).

**Cleanup path.** Deleting a test resource ARTEX created is *not* a general
validated write. It is a separate, narrowly-scoped operation
(`operation="cleanup"`) permitted **only** when `tr.origin == "artex_created"`
and `tr.disposable`, always logged to the WriteLedger with
`rollback_status=not_needed`. It is specified here but can ship after the
create/update path.

**Signature change & call sites.** `authorize()` gains `test_resources` and
`test_environments` parameters, both defaulting to empty tuples:
`authorize(action, auth, scope, test_resources=(), test_environments=(), now=None)`.
With no test resources/environments and non-mutating actions, behaviour is
identical to today. Because both default empty, a mutating action with no
configured environment is denied at (F.1) — writes are impossible until a human
approves an isolated non-production environment **and** grants controlled writes.

---

## 4. Evidence capture & deterministic redaction (Level 3)

### 4.1 Capture flow
1. Engine performs an **allowed** validated action (read or controlled write).
2. It captures the exact `request` + `response` (and, for writes, before/after
   test-resource state) **in memory**.
3. Compute `original_sha256` over the raw capture (integrity anchor).
4. Run the **deterministic redactor** (§4.2).
5. Persist **only** the redacted form as an `http_exchange` evidence row, with
   `redacted=True`, `original_sha256`, and `provenance`. Raw capture is
   discarded; secrets/PII are never written to disk or DB.
6. Add an `impact_statement` evidence row (what a test account could access/do,
   expressed against the test resource only).

### 4.2 Redactor (pure, deterministic, unit-tested)
Applied to headers, cookies, URLs, and bodies:

- **Header denylist** → `***REDACTED***`: `authorization`, `proxy-authorization`,
  `cookie`, `set-cookie`, `x-api-key`, `api-key`, `x-auth-token`,
  `x-amz-security-token`, `www-authenticate`.
- **Body key denylist** (JSON/form keys, case-insensitive): `password`, `passwd`,
  `secret`, `token`, `access_token`, `refresh_token`, `api_key`, `authorization`,
  `client_secret`, `private_key`, `ssn`, `credit_card`, `card_number`, `cvv`.
- **Pattern redaction** (value-level): JWT (`eyJ[...]`), Bearer tokens, AWS keys
  (`AKIA[0-9A-Z]{16}`), generic 32+ hex/secret-like strings, emails, E.164 phone
  numbers, PAN via Luhn, common national-ID formats.
- **Default-deny bodies:** store a bounded, redacted excerpt (e.g. ≤ 2 KiB). For
  binary/non-text or unpar=seable bodies, store **only** `content_type`,
  `length`, and a hash — no excerpt.
- **URL/query:** redact token-like query params (`access_token`, `sig`, `key`).
- Output records a `redactions` list `[{field, rule, count}]` for auditability
  (what was masked, not the value).

**Residual-risk stance:** redaction is best-effort for novel secret shapes;
therefore bodies are excerpt-bounded and may be omitted entirely. The
`original_sha256` proves integrity without retaining the sensitive original.

### 4.3 Provenance & integrity
- Each evidence row: `sha256` (of stored, redacted data) + `original_sha256` +
  `provenance`. Provenance may hash-chain (`chain_prev_sha256`) across a
  finding's evidence for tamper-evidence.
- The `AuditEvent` log (existing, append-only) records the gate Decision for
  every action; the `WriteLedger` records every write + reversal state.

---

## 5. Threat model

Assets protected: production data integrity, customer secrets/PII, the scope
boundary, authorization integrity, evidence integrity.

| # | Threat | Control |
|---|--------|---------|
| T1 | AI proposes an out-of-scope or destructive write | Gate deny-by-default; AI can't set grants; scope + forbidden-ops checks |
| T2 | Write hits a production system | **Environment gate (F.1)** — writes only against an approved, isolated, `non_production` environment; production is read-only; **plus** ARTEX-created disposable resource in that environment |
| T3 | Engine/AI self-escalates grants/approval/classification/confirmation | `allow_controlled_writes`, the per-assessment confirmation, and environment `approved`/`classification`/`isolated` are set **only** by the single authenticated operator account via the API; no engine/AI write path; every such field must be attributed to `operator_id` or the gate denies |
| T17 | Stale/reused confirmation (prior assessment or none) | Gate (F.0) requires a **fresh** confirmation whose `assessment_id` matches and `confirmed_by == operator_id`; missing/mismatched/inactive ⇒ deny. Required before the first controlled write in each assessment |
| T2b | Production resource mislabelled `disposable` | Irrelevant to the decision — the **environment classification** gate denies writes to production regardless of any per-resource label (req. 6) |
| T13 | Environment cannot be reliably classified (`unclassified`, or no mapping) | **Fail closed** — deny (req. 7) |
| T14 | `operator_declared` resource used as a write target | Denied by default policy (F.3); such resources are read-only |
| T15 | Target claimed by two environments (ambiguous) | `map_target_to_environment` returns None on multi-match ⇒ deny |
| T16 | Resource in approved env A, target in env B (cross-env confusion) | `tr.environment_id != env.id` ⇒ deny |
| T4 | Bulk or destructive modification | `write_batch_size ≤ 1`, `DESTRUCTIVE_OPS` denied, `write_quota`, reversibility required |
| T5 | Secret/PII leaks into stored evidence | Deterministic redactor + default-deny bodies + store `original_sha256`, not original |
| T6 | Scope bypass via confused target (URL/host/IP/CIDR) | Reuse existing `in_scope` (already tested); test-resource `scope_target` **also** re-checked against scope |
| T7 | Expired/replayed authorization | Existing status + expiry checks |
| T8 | Evidence tampering | `sha256` + `original_sha256` + provenance hash-chain + append-only audit & ledger |
| T9 | Test credential misuse / leakage | Credential isolation: only `auth.test_accounts`; referenced by name, never embedded; redactor strips from evidence |
| T10 | Test resource actually points at real data | `origin ∈ {artex_created, operator_declared}` + `disposable=True` + operator attestation; deny otherwise |
| T11 | Write leaves residual test state | WriteLedger tracks `reversible` + `rollback_status`; cleanup path; unreversed writes flagged in reports |
| T12 | Idempotency/retry double-write | Ledger dedupe by `action_id`; quota counts committed writes only |

**Explicit trust assumption (documented, not hidden):** ARTEX cannot
intrinsically know whether a target is production or test. The guarantee
"production customer data is never modified" is enforced by, in order: **(a)** the
target must map to a single **approved, isolated, `non_production` TestEnvironment**
(production ⇒ read-only; ambiguous/unclassified ⇒ deny, fail closed); **(b)** the
write must target an **ARTEX-created, disposable** resource inside that same
environment; **(c)** reversibility + safety classifier; **(d)** credential
isolation. The residual trust reduces to the **single authenticated operator** correctly
**approving and classifying an environment as isolated/non-production** and
issuing the **fresh per-assessment confirmation** — all auditable, attributable
decisions recorded with the operator's identity and timestamp (in the
Authorization, TestEnvironment, and WriteLedger: `operator_id`, `approved_by`,
`approved_at`, `granted_by`, `granted_at`, `env_approved_by`). `operator_declared`
resources are read-only by default policy, removing the weakest prior link. There
is exactly **one** authorized operator account; no second approver is required.
AI agents and automated engines can never grant, approve, classify, or confirm.

---

## 6. Test plan (positive + negative for every condition)

All new tests live in `tests/test_controlled_validation.py` and
`tests/test_redaction.py`. **Existing 54 tests must remain unmodified and green.**

### 6.1 Gate — read-validation
- ✅ `validated`, non-mutating, in-scope, auth `validated` → **allow**.
- ❌ `validated` non-mutating but auth only `safe` → deny (intensity).

### 6.2 Gate — controlled-write, one test per condition (positive + negative)
| Condition | Positive (allow) | Negative (deny) |
|-----------|------------------|-----------------|
| grant | `allow_controlled_writes=True` + all else ok → allow | grant False → deny, reason has `"mutating"` |
| **grant by operator** | `granted_by == operator_id` | `granted_by` ≠ operator / set by engine → deny |
| **fresh confirmation** | active confirmation, `confirmed_by==operator_id`, `assessment_id` matches → allow | missing / inactive / wrong operator / confirmation from another assessment → deny |
| **env approved by operator** | `approved_by == operator_id` | approved by a non-operator identity → deny |
| intensity | intensity `validated` | intensity `safe` with write → deny |
| **env approved** | `approved=True` + all else ok → allow | `approved=False` → deny |
| **env isolated** | `isolated=True` | `isolated=False` → deny |
| **env non-production** | `classification="non_production"` | `classification="production"` → deny **even if resource `disposable=True`** |
| **env classifiable** | target maps to exactly one approved env | `classification="unclassified"` / no mapping / multi-match → deny (fail closed) |
| **resource origin** | `origin="artex_created"` → allow | `origin="operator_declared"` → deny (default policy) |
| **resource ∈ env** | `tr.environment_id == env.id` | resource in a different env → deny |
| test resource present & disposable | valid active disposable TR → allow | missing / non-disposable / `cleaned_up` TR → deny |
| TR in scope | `scope_target` in scope | TR from another host/assessment → deny |
| reversible | `reversible=True` → allow | `reversible=False` → deny |
| not bulk | `write_batch_size=1` | `=2` → deny |
| quota | `writes_used < write_quota` | quota exhausted → deny |
| credential isolation | `credential_ref ∈ test_accounts` | ref not listed → deny |
| forbidden op | `update` allowed | `delete` via validated path → deny |

Each row is an independent test that holds all other conditions valid and flips
only the one under test, so a single failing check is provably sufficient to deny.

### 6.3 Compatibility (must pass **unchanged**)
- `test_denies_mutating_action_always`: default auth + mutating write → **deny**,
  reason still contains `"mutating"`.
- All Phase 1/2 authorization, discovery, ASRI, registry, API tests unchanged.
- Property check: for every existing non-mutating `Action`, the new
  `authorize()` returns an identical Decision to the current implementation
  (golden comparison).

### 6.4 Evidence & redaction
- ✅ secret in header/body/URL → masked in stored evidence; `redacted=True`.
- ✅ benign values preserved (no over-redaction of non-secret fields).
- ✅ JWT / AWS key / email / PAN(Luhn) / bearer → masked.
- ✅ binary body → only `content_type`+`length`+hash stored, no excerpt.
- ✅ `original_sha256` present and ≠ stored `sha256`; raw not persisted.
- ✅ provenance populated; hash-chain links evidence rows.

### 6.5 Ledger & audit
- ✅ every allowed write writes one WriteLedger row + one AuditEvent allow.
- ✅ every denied write writes an AuditEvent deny (and optional ledger `deny`).
- ✅ idempotent retry with same `action_id` does not double-count quota.
- ✅ WriteLedger row records **environment identity** (`environment_id`,
  `environment_classification`), `test_resource_id`, `authorization_grant`,
  `operator_id`, the confirmation (`confirmed_by`/`confirmed_at`), and operator
  attribution (`granted_by`, `env_approved_by`) — all populated (req. 8).

---

## 7. Edge cases & handling

1. **Ungranted mutating action** → denied; reason contains `"mutating"`
   (preserves existing test). *Primary compatibility edge.*
2. **Grant True but intensity `safe`** → denied (writes require `validated`).
3. **Grant True, no environment configured** → every write denied at (F.1)
   (empty environment list = deny-all; writes impossible by default).
4. **Grant True, environment `unclassified`** → denied, fail closed (req. 7).
5. **Environment `production`, resource `disposable=True`** → denied — production
   is read-only regardless of per-resource label (req. 6).
6. **Environment `non_production` but `isolated=False`** → denied (must be
   attested isolated).
7. **Environment `non_production`+isolated but `approved=False`** → denied
   (human approval required).
8. **Target claimed by two approved environments** → ambiguous → None → denied.
9. **Resource `origin="operator_declared"`** → denied by default policy (read-only).
10. **Resource in env A, target maps to env B** → `environment_id` mismatch → denied.
11. **TR disposable but `scope_target` out of scope** → denied (scope + env +
    resource allowlists must all agree).
12. **TR belongs to a different assessment** → `resolve()` → None → denied.
13. **Delete / cleanup** → only via the separate `cleanup` path for
    `artex_created` disposable resources in an approved env; never via general
    validated writes.
14. **Bulk write (batch > 1)** → denied; engines must issue single-resource writes.
15. **Quota exhausted mid-job** → subsequent writes denied; job continues
    read-only; reported.
16. **Reversibility unknown** (engine cannot classify) → treated as
    non-reversible → denied (conservative default).
17. **Environment revoked mid-job** (`status != active`) → next write denied;
    re-verified per action (no cached eligibility).
18. **Binary/non-UTF-8 or unparseable body** → metadata-only evidence, no excerpt.
19. **Secret in an unexpected shape** → excerpt bound + possible full-body
    omission; `original_sha256` preserves integrity. Residual risk documented.
20. **Credential ref present but not in `test_accounts`** → denied.
21. **Concurrent writes to one resource** → serialized by quota + ledger; dedupe
    by `action_id`; document last-writer semantics.
22. **Authorization expires mid-validation** → next action denied by existing
    expiry check; in-flight write already committed is logged for reversal.
23. **No fresh confirmation for the assessment** (or one reused from a prior
    assessment) → denied at (F.0); the operator must issue a fresh confirmation
    before the first controlled write in each assessment.
24. **Grant / approval / confirmation attributed to a non-operator identity**
    (e.g. an engine or a different account) → denied (must equal `operator_id`).
25. **Operator approves a production environment as non-production** → outside the
    gate's detection; this is a **single, auditable, attributable** operator
    decision (`operator_id` + `approved_by` + `approved_at` + classification,
    recorded in the ledger), not a per-record judgement (see §5 trust
    assumption). Single-operator model — no second approver is required.

---

## 8. Rollout (post-approval, incremental — each step independently tested)

1. Data model: `TestEnvironment`, `TestResource`, `WriteLedger`, Authorization
   (operator_id, grant + `granted_by`/`granted_at`, `cw_confirmation`) + Evidence
   columns (+ migration note; Alembic tracked separately). A single authenticated
   operator account is the only principal permitted to set approvals, grants,
   classifications, and the per-assessment confirmation.
2. `Action`/`AuthorizationRecord` field additions (defaults preserve behaviour).
3. `authorize()` mutating branch + `test_resources`/`test_environments` params
   (golden-compare to prove non-mutating path unchanged).
4. Redactor module + tests.
5. Evidence capture wiring in a validation engine (Engine D read-validation
   first, then controlled-write).
6. API: grant controlled writes, manage test resources, run validation, fetch
   redacted evidence.
7. Docs + CHECKLIST update.

**No step is started until this ADR + spec are approved.**

# Phase 5 — Controlled Validation & Evidence: Technical Specification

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
| **Controlled-write validation** | `validated` | yes | `allow_controlled_writes=True` **and** a matching `TestResource` **and** test-account credential | ⛔ blocked today → unblocked by this spec |

Read-validation needs **no gate change** — it is unblocked the moment an
assessment is authorized at `intensity=validated`. This spec focuses on the
controlled-write path and the evidence layer that both capabilities feed.

---

## 2. Data model changes

### 2.1 `Authorization` (extend existing ORM `models.Authorization`)

New columns (all default to the safe/empty value):

| Column | Type | Default | Meaning |
|--------|------|---------|---------|
| `allow_controlled_writes` | bool | **False** | Human grant enabling the controlled-write path. |
| `write_quota` | int | **0** | Max controlled writes permitted for the whole assessment. |
| `writes_used` | int | 0 | Counter (incremented by the WriteLedger, read by the gate caller). |
| `test_accounts` | JSON | `[]` | List of **credential reference names** (env-var/vault keys), never secret values. |
| `test_resource_scope_hash` | str | `""` | SHA-256 of the canonical test-resource allowlist (tamper-evidence). |

`AuthorizationRecord` (the runtime value object in `authorization.py`) gains the
mirror read-only fields: `allow_controlled_writes: bool = False`,
`write_quota: int = 0`, `writes_used: int = 0`, `test_accounts: tuple[str,...] = ()`.

### 2.2 `TestResource` (new table + runtime `TestResourceRef`)

The disposable test-resource allowlist. Writes are permitted **only** to
resources listed here.

| Column | Type | Meaning |
|--------|------|---------|
| `id` | str (uuid) | PK |
| `assessment_id` | FK | Owning assessment |
| `kind` | str | `record` \| `object` \| `account` \| `file` |
| `identifier` | str | Stable handle, e.g. `https://api.example.com/orders/{test_id}` or a synthetic key |
| `scope_target` | str | Host/URL used for the in-scope check (must match target allowlist) |
| `origin` | str | `artex_created` \| `operator_declared` |
| `disposable` | bool | Must be **True** to be writable |
| `status` | str | `active` \| `cleaned_up` \| `revoked` |
| `attested_by` | str | Operator who declared it disposable (for `operator_declared`) |
| `created_at` / `note` | — | provenance |

Runtime `TestResourceRef(id, identifier, scope_target, disposable, status)` is
passed into the gate (gate stays pure — no DB access inside `authorize()`).

### 2.3 `WriteLedger` (new table)

Append-only record of every controlled write *attempted* and its reversal state
— the attribution + reversibility backbone.

| Column | Type | Meaning |
|--------|------|---------|
| `id` | str | PK (also the `action_id`, used for idempotency/dedupe) |
| `assessment_id` / `authorization_id` | FK | attribution |
| `test_resource_id` | FK | **required** — every write maps to a test resource |
| `engine` / `actor` | str | who performed it |
| `operation` | str | `create` \| `update` \| `cleanup` (no `delete` outside cleanup) |
| `decision` | str | `allow` \| `deny` (mirrors the gate Decision) |
| `reversible` | bool | classifier verdict |
| `rollback_status` | str | `not_needed` \| `pending` \| `done` \| `failed` |
| `before_ref` / `after_ref` | JSON | redacted state refs for reversal/evidence |
| `created_at` | — | timestamp |

### 2.4 `Evidence` (extend existing ORM `models.Evidence`)

| New column | Type | Meaning |
|------------|------|---------|
| `redacted` | bool | True once the deterministic redactor has run |
| `original_sha256` | str | SHA-256 of the **pre-redaction** material (computed in memory; raw discarded) |
| `provenance` | JSON | `{engine, actor, authorization_id, assessment_id, action_id, test_resource_id, tool, observed_at, chain_prev_sha256}` |

New evidence `kind` values: `http_exchange`, `impact_statement`,
`test_resource_ref`. Existing kinds (`dns`, `http_fingerprint`, `tls`,
`api_doc`, `sensitive_file`, `asri_analysis`) are unchanged.

### 2.5 `Action` (extend runtime dataclass in `authorization.py`)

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
    if action.operation in DESTRUCTIVE_OPS:            # delete/drop/truncate/...
        deny("mutating action uses a destructive operation")      # cleanup handled separately
    if action.write_batch_size > 1:
        deny("mutating action is bulk (batch > 1)")
    if auth.writes_used >= auth.write_quota:
        deny("mutating action exceeds write quota")
    if not action.reversible:
        deny("mutating action is not reversible")
    tr = resolve(action.test_resource_id, test_resources)
    if tr is None or not tr.disposable or tr.status != "active":
        deny("mutating action lacks a valid disposable test resource")
    if in_scope(tr.scope_target, scope) is None:
        deny("mutating action: test resource not in target scope")
    if action.credential_ref not in auth.test_accounts:
        deny("mutating action: credential not in authorized test accounts")

    return Decision(allow, "authorized controlled write",
                    matched_scope=matched, matched_test_resource=tr, checks=...)
```

`Decision` gains `matched_test_resource` and new `checks` keys:
`controlled_write_granted`, `intensity_is_validated`, `test_resource_in_scope`,
`reversible_ok`, `not_bulk`, `within_quota`, `credential_isolated`.

**Cleanup path.** Deleting a test resource ARTEX created is *not* a general
validated write. It is a separate, narrowly-scoped operation
(`operation="cleanup"`) permitted **only** when `tr.origin == "artex_created"`
and `tr.disposable`, always logged to the WriteLedger with
`rollback_status=not_needed`. It is specified here but can ship after the
create/update path.

**Signature change & call sites.** `authorize()` gains a `test_resources`
parameter. To keep all current callers working unchanged, it defaults to an
empty list: `authorize(action, auth, scope, test_resources=(), now=None)`. With
no test resources and non-mutating actions, behaviour is identical to today.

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
| T2 | Write hits a production (non-test) record | **Test-resource allowlist** — writes only to `disposable` listed resources; everything else denied |
| T3 | Engine/AI self-escalates `allow_controlled_writes` | Grant is set only by a human via the authorize API; no engine/AI write path to Authorization; attested + hashed |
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
intrinsically distinguish a production record from a test record. The guarantee
"production customer data is never modified" is enforced by **(a)** writing only
to resources on the human-curated disposable allowlist, **(b)** reversibility,
and **(c)** operator attestation for `operator_declared` resources. If an
operator wrongly lists a production record as disposable, that is a
scope-authorization error outside the gate's power to detect; the allowlist +
attestation + audit trail make it visible and attributable.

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
| intensity | intensity `validated` | intensity `safe` with write → deny |
| test resource present & disposable | valid active disposable TR → allow | missing / non-disposable / `cleaned_up` TR → deny |
| TR in scope | `scope_target` in scope | TR from another host/assessment → deny |
| reversible | `reversible=True` → allow | `reversible=False` → deny |
| not bulk | `write_batch_size=1` | `=2` → deny |
| quota | `writes_used < write_quota` | quota exhausted → deny |
| credential isolation | `credential_ref ∈ test_accounts` | ref not listed → deny |
| forbidden op | `update` allowed | `delete` via validated path → deny |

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

---

## 7. Edge cases & handling

1. **Ungranted mutating action** → denied; reason contains `"mutating"`
   (preserves existing test). *Primary compatibility edge.*
2. **Grant True but intensity `safe`** → denied (writes require `validated`).
3. **Grant True, no test resources configured** → every write denied (empty
   allowlist = deny-all).
4. **TR disposable but `scope_target` out of scope** → denied (defense in depth;
   two allowlists must both agree).
5. **TR belongs to a different assessment** → `resolve()` returns None → denied.
6. **Delete / cleanup** → only via the separate `cleanup` path for
   `artex_created` disposable resources; never via general validated writes.
7. **Bulk write (batch > 1)** → denied; engines must issue single-resource writes.
8. **Quota exhausted mid-job** → subsequent writes denied; job continues
   read-only; reported.
9. **Reversibility unknown** (engine cannot classify) → treated as
   non-reversible → denied (conservative default).
10. **Binary/non-UTF-8 or unparseable body** → metadata-only evidence, no excerpt.
11. **Secret in an unexpected shape** → excerpt bound + possible full-body
    omission; `original_sha256` preserves integrity. Residual risk documented.
12. **Credential ref present but not in `test_accounts`** → denied.
13. **Concurrent writes to one resource** → serialized by quota + ledger; dedupe
    by `action_id`; document last-writer semantics.
14. **Authorization expires mid-validation** → next action denied by existing
    expiry check; in-flight write already committed is logged for reversal.
15. **Operator mislabels production data as disposable** → outside gate's
    detection; mitigated by attestation + allowlist + full audit/ledger trail
    (see §5 trust assumption).

---

## 8. Rollout (post-approval, incremental — each step independently tested)

1. Data model: `TestResource`, `WriteLedger`, Authorization + Evidence columns
   (+ migration note; Alembic tracked separately).
2. `Action`/`AuthorizationRecord` field additions (defaults preserve behaviour).
3. `authorize()` mutating branch + `test_resources` param (golden-compare to
   prove non-mutating path unchanged).
4. Redactor module + tests.
5. Evidence capture wiring in a validation engine (Engine D read-validation
   first, then controlled-write).
6. API: grant controlled writes, manage test resources, run validation, fetch
   redacted evidence.
7. Docs + CHECKLIST update.

**No step is started until this ADR + spec are approved.**

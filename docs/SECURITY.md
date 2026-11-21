# ARTEX Security Model

This document describes the enforced security controls. It complements
`docs/adr/ADR-0009-controlled-validation-gate.md` and `docs/PHASE5_SPEC.md`.

## Operator authentication (single-operator model)

ARTEX recognises **one designated operator account**. Identity is established
**server-side** and is never taken from a request field.

- **Mechanism:** server-side sessions. On `POST /operator/login` the server
  verifies the password (PBKDF2-HMAC-SHA256 + per-account salt) and issues an
  opaque session token. Only the token's **SHA-256 hash** is stored, so a DB
  leak does not expose live tokens. The token is returned once and set as an
  HttpOnly, SameSite=strict cookie; clients may also send `Authorization: Bearer`.
- **Identity resolution:** `require_operator` resolves the presented token to a
  stored `OperatorSession` → `OperatorAccount`. `operator_id` is read from that
  record. It is **fail-closed**: missing, unknown, expired, revoked, or
  inactive-account tokens → `401`; an authenticated non-operator identity → `403`.
- **AI / engines / workers** hold no session token and therefore cannot satisfy
  `require_operator`; privileged operations are unreachable to them via the API.
  They can only *propose* actions; the deterministic gate and operator-authored
  records decide.
- **Bootstrap:** set `ARTEX_OPERATOR_USERNAME` + `ARTEX_OPERATOR_PASSWORD` to
  seed the operator on first startup; rotate the password after first login.
  Sessions expire after `ARTEX_SESSION_TTL_MINUTES` (default 720).

## Privileged endpoints

All of these require the authenticated operator and write an immutable
`AuditEvent` (actor = `operator:<username>`, with `operator_id`):

| Endpoint | Action |
|----------|--------|
| `POST /assessments/{id}/test-environments` | create a test environment (operator sets name/classification/isolation/scope) |
| `POST /test-environments/{id}/approve` | approve it; `approved_by` is the server-side operator id |
| `POST /assessments/{id}/test-resources` | register an **ARTEX-created, disposable** test resource (origin forced server-side) |
| `POST /assessments/{id}/controlled-writes/grant` | grant controlled writes; `operator_id`/`granted_by` server-side |
| `POST /assessments/{id}/controlled-writes/confirm` | issue the fresh per-assessment confirmation; `confirmed_by` server-side |

Each endpoint:
- requires authenticated operator identity (derived server-side),
- validates inputs and checks scope **before** changing state (e.g. an
  environment's `scope_targets` must be a subset of the assessment scope),
- **rejects** any attempt to override approval/operator fields — request schemas
  use `extra="forbid"`, so sending `operator_id`, `approved_by`, `approved`,
  `granted_by`, etc. returns `422`,
- fails closed if authentication/authorization cannot be established.

## Controls preserved (unchanged by this work)

The authentication layer sits **in front of** — and does not replace — the
deterministic controls:

- **Scope / intensity / expiry / deny-by-default** in `authorize()`.
- **Controlled-write gate** (ADR-0009): validated intensity, operator grant,
  fresh per-assessment confirmation, approved isolated **non-production**
  environment (production is read-only; ambiguous/unclassified fail closed),
  ARTEX-created disposable resource in scope, reversibility + safety classifier,
  credential isolation.
- **Evidence redaction** (deterministic) + integrity hashes + provenance.
- **Audit + WriteLedger** for every allow/deny and every controlled write.

The operator endpoints only set the operator-authored inputs the gate reads;
the gate still independently re-validates **every** write.

## Regression coverage

`backend/tests/test_operator_auth.py` asserts: unauthenticated approval/grant
rejected, client `operator_id`/approval-field spoofing rejected, non-operator
identity rejected, no-session (AI/engine) access rejected, revoked and expired
sessions rejected, server-derived `approved_by`, valid operator setup enabling a
controlled write, and production-read-only still enforced end-to-end.

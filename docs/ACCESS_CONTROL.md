# Phase 6 — Unauthorized-Exposure Detection & Demonstration

A first-class capability that determines whether private APIs, backend
functionality, sensitive records and privileged operations are exposed to
**unauthorized users** — distinct from whether the operator is authorized to run
the assessment (Phase 5). It does real **source-to-handler access-control
analysis**, runtime verification with controlled personas, exposure-path
reconstruction, and a company-facing demonstration report.

## Pipeline

```
source tree ──▶ static analyzer (ast) ──▶ RouteModel per endpoint
                    │
                    ▼
            deterministic AC checks ──▶ ACFinding (weakness, class, severity)
                    │                          │
                    ▼                          ▼
          exposure-path reconstruction   persisted as Finding + Evidence
                    │                          │
                    ▼                          ▼
        runtime verification (personas) ─▶ sanitized evidence, confidence upgrade
                    │
                    ▼
          company demonstration report (JSON + sanitized HTML)
```

## 1. Static analysis (`static_analyzer.py`)
AST-based (Python/FastAPI/Flask). Per endpoint it records: path, method,
**exact file and line**, authentication dependencies, role/authorization checks,
ownership checks, object-id fetches, mass-assignment, and response shaping.
Other frameworks are future analyzers behind the `SourceAnalyzer` protocol.

## 2. Deterministic checks (`checks.py`)
Missing authentication, unauthorized write, unprotected admin, **BFLA** (user →
admin), **BOLA/IDOR** (object by id without ownership), **mass assignment**,
**excessive data exposure**. Keyed on missing/ineffective controls — *private or
undocumented is never, by itself, a finding*. Protected endpoints are reported
as `ac_class="protected"`.

### Classification — six honest classes (never conflated)
A single function, `report.classify(source_class, runtime_evidence)`, is the sole
source of truth; finding badges **and** summary counts both use it, so they
always agree.

| Class | Meaning |
|-------|---------|
| `source_weakness` | Confirmed missing/ineffective control in code |
| `potential` | Plausible exposure requiring runtime validation (carries an inference note) |
| `runtime_reachable` | Runtime-tested and reachable, but access was correctly controlled (not unauthorized) |
| `runtime_unauthorized_confirmed` | A **correlated** runtime request actually obtained unauthorized access |
| `protected` | Effective controls present |
| `inconclusive` | Runtime test ran but could not determine the outcome (error/ambiguous) |

**Correlation requirement.** A runtime result only affects a finding when its
endpoint **and** HTTP method match that finding (recorded as `matched`), and a
finding is upgraded to `runtime_unauthorized_confirmed` only when a *matched*
request obtained unauthorized access. A mismatched result is still stored but is
labelled and never confirms the finding. `verify_finding()` builds the request
from the finding itself, so the endpoint/method match by construction; every
runtime evidence row carries `validation_run_id`, `finding_id`, `assessment_id`,
`finding_endpoint`, `method`, `matched`, and `confirms_finding`.

## 3. Exposure path (`exposure.py`)
Reconstructs: public entry → route → auth middleware → authz check → controller →
service → db query → data, and marks the **break point** (first missing/ineffective
control) with a plain-language explanation.

## 4. Runtime verification (`verifier.py`)
Controlled personas — **anonymous, user_a, user_b, admin** — over an injectable
HTTP backend (synthetic in tests, live via httpx in the field). **Read-only by
default**: no-auth, cross-user BOLA, user→admin BFLA, excessive-exposure, and a
legitimate-access control case. Every request/response is **redacted** before
storage (tokens, cookies, passwords, PII) with an integrity hash.

**Writes never bypass Phase 5.** An unauthorized-write demonstration is executed
through `ControlledWriteService` via `HttpWriteExecutor`, so the deterministic
gate runs first (approved non-production environment, ARTEX-created disposable
resource, operator grant + fresh confirmation). Without those, the gate denies
and the target is never contacted.

## 5. The 7-point "how access occurs" explanation
For each finding: (1) protected resource, (2) how discovered, (3) control that
should prevent it, (4) the weakness, (5) potential impact, (6) what ARTEX
verified, (7) **inference vs verified** — theoretical paths are never presented
as confirmed runtime access.

## 6. Company demonstration report (`report.py`)
Structured JSON + a sanitized, self-contained HTML report (escaped, no external
resources) showing: exposure-path diagram with the break point, vulnerable
endpoint + backend component, source evidence (file:line), sanitized runtime
request/response, synthetic data involved, integrity hashes, severity/impact,
remediation, before/after, and suggested regression tests. All content is
redacted and derived from synthetic data in isolated non-production environments.

## API (operator-gated)
```
POST /assessments/{id}/access-control/analyze        {source_root}
GET  /assessments/{id}/access-control/report         # JSON
GET  /assessments/{id}/access-control/report.html    # sanitized HTML
```
All require the authenticated operator; `analyze` is audited. Inputs are
validated (`extra="forbid"`; `source_root` must be a directory).

## Boundaries (preserved)
- No real customer data is accessed, retained, exported, or displayed; demos use
  synthetic records in approved non-production environments.
- No alternative execution path around the Phase 5 gate; controlled writes remain
  gated, audited, and ledgered.
- Operator authentication, controlled-write restrictions, evidence redaction,
  audit logging and production-read-only protections are unchanged.

## Live-target readiness (`LiveHttpBackend`)

For verification against a real, explicitly authorized target, `LiveHttpBackend`
is a drop-in `HttpBackend` that is **gate-guarded**:

- Before every request it runs the deterministic gate on a **non-mutating**
  `validated` read action, so the target host must be in the active assessment's
  **scope**, the authorization must be **active/unexpired**, and the intensity
  must be **granted**. If the gate denies, a `ScopeRefused` is raised and **no
  network call is made** (verified by tests with a fake transport).
- Personas are explicit; **credentials are resolved by env-var reference**
  (`Persona.token_env`) and never stored in reports (redaction also strips them).
- Read-only by default; **controlled writes still go through the Phase 5
  `ControlledWriteService`** (via `HttpWriteExecutor`) — this backend never writes.
- The transport is injectable, so no external calls are made in tests.

This reuses the **existing** gate (the non-mutating path) and adds a scope guard
for reads — it does **not** change the gate or add permissions; it only further
restricts. No external target is contacted as part of the test suite.

## Known limitations
- The static analyzer covers Python/FastAPI/Flask patterns via `ast`; other
  frameworks (Express/Django/Spring) are future analyzers. BOLA/mass-assignment/
  excessive-exposure are deterministic **heuristics** → classed `potential` until
  runtime-confirmed.
- `LiveHttpBackend` is ready and unit-tested with a fake transport; running it
  against an actual external target requires separate approval + configuration
  (personas, credentials, scope) and is out of scope for the test suite.
- "Generate the fix" currently produces precise remediation guidance + a
  **valid** regression-test scaffold, not an automated source patch.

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

### Classification (never conflated)
| Class | Meaning |
|-------|---------|
| `source_weakness` | Confirmed missing/ineffective control in code |
| `runtime_confirmed` | A controlled test persona actually obtained unauthorized access |
| `potential` | Plausible exposure requiring runtime validation (carries an inference note) |
| `protected` | Effective controls present |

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

## Known limitations
- The static analyzer covers Python/FastAPI/Flask patterns via `ast`; other
  frameworks (Express/Django/Spring) are future analyzers. BOLA/mass-assignment/
  excessive-exposure are deterministic **heuristics** → classed `potential` until
  runtime-confirmed.
- Live runtime verification needs an authorized HTTP endpoint + configured
  personas; the engine/service support it, but a turnkey REST driver for live
  targets is not yet exposed (tests use the synthetic backend).
- "Generate the fix" currently produces precise remediation guidance + a
  regression-test scaffold, not an automated source patch.

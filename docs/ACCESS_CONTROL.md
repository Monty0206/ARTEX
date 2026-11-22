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
is a drop-in `HttpBackend` that is **gate-guarded and SSRF-resistant**. Every
connection — including each redirect hop — must pass, in order, **before any
network call** (a failure raises `ScopeRefused`/`BlockedDestination` with zero
network calls):

1. **HTTP method allowlist** — read-only (`GET`/`HEAD`/`OPTIONS`). Writes are
   refused and must go through the Phase 5 `ControlledWriteService`.
2. **Scheme allowlist** — `https` (`http` only if `allow_http`).
3. **Port allowlist** — configurable; non-allowlisted ports (e.g. 22, 25, 6379)
   are refused.
4. **The deterministic authorization gate** (unchanged) on a **non-mutating
   `validated` read**: host in scope, authorization active/unexpired, intensity
   granted.
5. **DNS resolution + IP validation (anti-rebinding)** — the host is resolved and
   every candidate address checked; **private / loopback / link-local / reserved
   / metadata (169.254.169.254)** addresses are refused **unless** an `ip`/`cidr`
   scope entry explicitly authorizes them. The validated IP is **pinned** for the
   connection, so a name cannot be rebound to an internal address between check
   and connect.

**HTTPS resolver pinning.** The default transport connects to the exact validated
IP (the connect URL's authority is the pinned IP, so no second DNS resolution
occurs during connection establishment) while preserving the original hostname
for TLS via the `sni_hostname` request extension (httpcore maps it to
`server_hostname`). This gives correct **SNI** and full **certificate chain +
hostname verification against the original hostname**. TLS verification is
**never disabled**. A fresh client with keep-alive disabled is used per hop, so
no pooled connection can be reused with a stale/invalid pin.

**Redirects** are followed manually and bounded by `max_redirects`; each hop
repeats the complete resolve→validate→pin process, and **credentials are sent
only to the original host** (dropped on any cross-host redirect). **Limits**:
per-request `timeout`, a `max_bytes` response cap (streamed, enforced), bounded
redirects, and capped connections. The default transport sets `trust_env=False`
so it connects directly to the pinned IP.

**Evidence fidelity**: `last_meta` records the actual destination (final URL),
method, redirect history (per-hop URL, pinned IP, status, `creds_sent`,
decision), pinned IP, and the authorization decision; the verifier merges this
(sanitized) into each finding's runtime evidence.

Personas are explicit; **credentials are resolved by env-var reference**
(`Persona.token_env`) and never stored in reports (redaction strips them). The
transport and resolver are injectable, so **no external target is contacted in
the test suite** — SSRF defenses are proven with an injected resolver/transport,
and the real transport is exercised only against a local synthetic server on
`127.0.0.1` (explicitly ip-scoped).

This reuses the **existing** gate (the non-mutating path) and only **adds**
guards — it does **not** change the authorization model or add permissions.

## Known limitations
- The static analyzer covers Python/FastAPI/Flask patterns via `ast`; other
  frameworks (Express/Django/Spring) are future analyzers. BOLA/mass-assignment/
  excessive-exposure are deterministic **heuristics** → classed `potential` until
  runtime-confirmed.
- `LiveHttpBackend` is ready and security-reviewed (SSRF defenses tested with an
  injected resolver/transport + a local synthetic server); running it against an
  actual external target requires separate approval + configuration (personas,
  credentials, scope) and is out of scope for the test suite.
- **HTTPS resolver pinning is implemented** (connect to the validated IP,
  preserve SNI + full cert/hostname verification, no second DNS resolution,
  per-hop re-validation, no stale pooled connections). It is proven against a
  local synthetic HTTPS server with a self-signed test cert (SNI capture, correct
  vs incorrect hostname, rebinding/redirect blocks). Running against an actual
  external HTTPS target still requires separate approval + configuration.
- "Generate the fix" currently produces precise remediation guidance + a
  **valid** regression-test scaffold, not an automated source patch.

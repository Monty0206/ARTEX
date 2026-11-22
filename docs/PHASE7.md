# Phase 7 — Real-World Application Intelligence & Autonomous Assessment

This phase advances ARTEX toward assessing real, explicitly authorized
applications: multi-framework source intelligence, an autonomous workflow that
chains the deterministic modules, and reporting that **clearly separates real
observations from test fixtures**. No external target was contacted during
development; all tests use fixtures and local servers.

## Honest stage status

| Stage | Status | Notes |
|-------|--------|-------|
| A. Deep source-code intelligence | ✅ Python / 🟡 others | Python via `ast` (auth deps, role & ownership checks, object-id fetch, mass assignment, sensitive return). JS/Go via real call-structure parsing. |
| B. Real private API discovery | 🟡 partial | Routes, handlers, middleware, auth/role checks, path params, admin/internal flags extracted; DB-op / serializer / service-to-service inference is heuristic (Python) and documented, not exhaustive. |
| C. Attack-path reconstruction | ✅ done | Exposure engine: entry → route → auth → authz → controller → service → db → data, with the exact break point and **evidenced vs inferred** nodes. |
| D. Multi-persona access analysis | ✅ done | Personas (anonymous / user_a / user_b / admin), cross-user & user→admin checks, before/after, correlated evidence. |
| E. Real-world validation orchestration | ✅ done | `AssessmentOrchestrator` 13-step workflow; operator-gated validation; runtime via the gate-guarded `LiveHttpBackend`; writes via Phase 5 only. |
| F. Evidence & reporting | ✅ done | Seven-status taxonomy + `origin` (real_target vs fixture); integrity hashes; validation-run / finding / assessment correlation ids. |
| G. Remediation verification | 🟡 partial | Before/after via `verify_finding` (unauthorized-before → denied-after → legitimate-still-works) + valid regression scaffolds. **Automated source-patch generation is not implemented** (recommendations + regression tests only). |
| H. Cross-framework support | ✅ Python+JS+Go / 🟡 others | Python (AST, deep), Express/Node (structural), Go (structural, auth-conservative). **Java/PHP are detected but not parsed** — reported honestly, never fabricated. |
| I. API & dashboard readiness | 🟡 partial | Operator-gated REST: `analyze`, `orchestrate`, `report`, `report.html`. **No Next.js dashboard** yet — the sanitized HTML report is the UI. |

## Multi-framework parsers (`engines/accesscontrol/frameworks/`)

- `PythonParser` — wraps the FastAPI/Flask AST analyzer (`analysis_depth="ast"`).
- `ExpressParser` — parses `app/router.METHOD(path, ...middleware, handler)` by
  **call structure** (balanced-args split), classifying middleware as auth/role
  (`analysis_depth="structural"`).
- `GoParser` — extracts routes from net/http/chi/gin/echo. Go middleware is
  router-level and not resolvable per-call, so `auth_detectable=False`: routes are
  reported as **inconclusive (undetermined auth)**, never as "missing auth".
- `MultiFrameworkAnalyzer.analyze_tree()` dispatches per file and reports
  **coverage**: which languages were parsed (and how deeply) and which were only
  **detected** (`.java`, `.php`, …) with no parser — no routes are invented for them.

## Autonomous orchestrator (`engines/orchestrator.py`)

13 steps: receive → verify scope/permissions → discover (Phase 2 gate) → analyze
source → correlate endpoints → reconstruct architecture → identify → prioritize →
propose validation → **operator approval** → permitted (read-only) validation →
correlate evidence → report.

- The **deterministic gate is the final authority**: discovery and runtime
  validation pass the gate; AI/engines cannot grant approval.
- Runtime validation runs **only** when an operator explicitly approves
  (`approve_validation=True` **and** an operator identity) **and** a verifier +
  base URL are configured. Otherwise the run stops at `operator_approval: pending`.
- Writes are never performed here — they go through the Phase 5
  `ControlledWriteService`.

## Real vs fixture (honesty guarantee)

Every finding carries `origin`:
- `fixture` — produced from a test fixture; **never** evidence of a real-world
  vulnerability.
- `real_target` — produced from an authorized assessment of a real application.

The report summary exposes `by_origin` and `has_real_target_findings`, and the
report notice states this explicitly. The seven statuses — **observed,
source_weakness, potential, runtime_reachable, runtime_unauthorized_confirmed,
protected, inconclusive** — are computed by one `classify()` so badges and counts
always agree.

## What has NOT been verified against a real target

Nothing in this repository has been run against an external application. All
results shipped here are from fixtures/local servers and are labelled `fixture`.
To validate a real authorized target, an operator configures `LiveHttpBackend`
(scope + personas + env-referenced credentials), approves validation, and runs the
orchestrator; results then carry `origin="real_target"`. This requires separate
operator approval and was intentionally not executed during development.

## Preserved controls

Deterministic authorization, operator authentication, scope enforcement,
controlled-write permissions + fresh confirmation, approved isolated environments,
ARTEX-created disposable resources, production-read-only, redaction, audit, and the
full HTTP/HTTPS SSRF defenses (resolve-validate-pin, redirect re-validation, TLS
verification, limits) are all unchanged. AI cannot grant authorization, expand
scope, or override restrictions.

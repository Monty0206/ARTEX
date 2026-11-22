# ARTEX Implementation Checklist

Legend: ✅ done · 🟡 scaffolded (interface + partial impl) · ⬜ not started

## Phase 1 — Foundation
- ✅ Repo structure
- ✅ Architecture docs (ARCHITECTURE, MODEL_POLICY, DEPLOYMENT, DECISIONS)
- ✅ Backend config (env-var based, no hardcoded secrets)
- ✅ DB models (Assessment, Authorization, Target, Asset, Finding, Evidence, AuditEvent, ModelCall)
- ✅ Pydantic schemas
- ✅ **Deterministic authorization & scope-enforcement core**
- ✅ Audit logging
- ✅ FastAPI app (health, assessments, scope, ai, findings routers)
- ✅ Test suite (authorization, ASRI, API)

## Phase 2 — Public Surface Discovery (Engine A)  ✅ IMPLEMENTED
- ✅ Working engine (`engines/discovery/`) over an injectable probe backend
- ✅ Scope-bound subdomain + DNS resolution (authorized candidates only)
- ✅ TCP port checks, HTTP fingerprinting (headers/tech/title), TLS inspection
- ✅ API-doc discovery (OpenAPI/Swagger) + sensitive-file checks (metadata only)
- ✅ Confidence classification: confirmed `exposed` vs suspected `discovered` vs `reachable`
- ✅ Every probe gated by `authorize()`; rate limits, timeouts, intensity cap
- ✅ Evidence with source/timestamp/sha256; full audit of allow+deny decisions
- ✅ Assets & findings mapped back to authorized scope (`scope_ref`)
- ✅ ASRI integration (advisory only; never elevates to `verified`)
- ✅ API: start/list/get job, assets, findings, analyze
- ✅ Live backend verified against a local HTTP target; 11 discovery tests
- 🟡 JS asset / source-map deep analysis (basic tech fingerprint only so far)
- ⬜ Passive-DNS / certificate-transparency subdomain enumeration
- ⬜ DB migrations (Alembic) — currently `create_all` only

## Phase 3 — Private API Intelligence (Engine B)
- 🟡 Engine interface + `PrivateApiEngine` skeleton
- ⬜ Source-repo route extraction (tree-sitter)
- ⬜ OpenAPI / GraphQL / WebSocket inventory
- ⬜ Architectural inventory w/ provenance (verified vs inferred)

## Phase 4 — Entry-Point & Architecture (Engine C)
- 🟡 Engine interface + `EntryPointEngine` skeleton
- ⬜ Attack-path graph (public → intermediate → private → protected)

## Phase 5 — Controlled validation gate + evidence (ADR-0009)  ✅ CORE IMPLEMENTED
- ✅ Gate extension: controlled-write path (additive, deny-by-default) in `authorize()`
- ✅ Single-operator model: human grant + per-assessment fresh confirmation; AI/engines can't grant
- ✅ Approved, isolated, non-production `TestEnvironment` required; production read-only; fail-closed
- ✅ ARTEX-created disposable `TestResource` allowlist; `operator_declared` read-only
- ✅ Reversibility + safety classifier (no destructive op, no bulk, write quota)
- ✅ Test-credential isolation
- ✅ Re-validated on **every** write via `ControlledWriteService` (injectable executor)
- ✅ Deterministic redaction (headers/body/URL/patterns) + integrity hash + provenance
- ✅ `WriteLedger` records env identity, resource, grant, operator attribution, confirmation
- ✅ Data model: TestEnvironment, TestResource, WriteLedger, Authorization + Evidence columns
- ✅ 46 gate/redaction/service tests (positive + negative per condition)
- ✅ **Operator authentication** — server-side sessions, PBKDF2, `require_operator` (fail-closed)
- ✅ **Secured operator REST endpoints** (login/logout/me; create/approve env; register resource;
  grant; confirm) — identity server-side, inputs validated, override fields rejected, audited
- ✅ **Alembic migrations** (baseline + Phase 5); clean install + existing-DB upgrade + rollback tested
- ✅ Security regression tests (unauth, spoofing, another identity, no-session, expired/revoked,
  tampering, valid operator, production-read-only) — all **116 tests pass**
- ⬜ Engine D/E/F: generate write *proposals* from findings; OWASP API Top 10 deterministic checks

## Phase 6 — Unauthorized-Exposure Detection & Demonstration  ✅ IMPLEMENTED
- ✅ Static source-to-handler access-control analyzer (ast; FastAPI/Flask) with exact file:line
- ✅ Deterministic checks: missing auth, unauthorized write, unprotected admin, BFLA, BOLA/IDOR,
  mass assignment, excessive data exposure (keyed on missing controls, not privacy)
- ✅ Classification: source_weakness / runtime_confirmed / potential / protected (never conflated)
- ✅ Exposure-path reconstruction (entry→route→auth→authz→controller→service→db→data) + break point
- ✅ Runtime verification with personas (anon/user_a/user_b/admin), read-only default, redacted evidence
- ✅ Writes routed through the Phase 5 gate (HttpWriteExecutor + ControlledWriteService) — no bypass
- ✅ 7-point "how access occurs" explanation (inference vs verified)
- ✅ Company demonstration report: JSON + sanitized self-contained HTML (before/after, integrity hashes)
- ✅ Operator-gated API (analyze / report / report.html); audited; inputs validated
- ✅ Six-class taxonomy (source_weakness/potential/runtime_reachable/runtime_unauthorized_confirmed/
  protected/inconclusive) — single `classify()`; badges and summary counts always agree
- ✅ Runtime↔finding correlation (endpoint+method `matched`); only matched+unauthorized confirms;
  `verify_finding()` builds the request from the finding; evidence carries run/finding/assessment ids
- ✅ Exposure-path nodes labelled evidenced vs **inferred**; valid Python regression scaffolds
- ✅ `LiveHttpBackend` — gate-guarded, **SSRF-resistant** live-target backend: method/scheme/port
  allowlists; gate (scope+intensity+expiry); DNS-resolve-then-validate with private/loopback/
  link-local/metadata blocking (anti-rebinding) + IP pinning; bounded redirects re-validated per hop
  with credential dropping on cross-host; timeout/size/connection limits; env-ref credentials; writes
  still via Phase 5. Rejections make **zero** network calls. No external calls in tests.
- ✅ Evidence records actual destination, method, redirect history, pinned IP, authorization decision.
- ✅ **HTTPS resolver pinning**: connect to validated IP, preserve SNI + full cert/hostname
  verification (verification never disabled), no second DNS resolution, per-hop re-validation, no
  stale pooled connections — proven against a local HTTPS server (SNI capture, right/wrong hostname).
- ✅ 48 tests (static file:line, exposure paths, personas, redaction, taxonomy, correlation/mismatch,
  before/after, SSRF review, HTTPS pinning: peer-IP/SNI/cert-success+fail/rebinding/redirect/zero-call,
  report + API) — all **164 tests pass**
- ⬜ More framework analyzers (Express/Django/Spring); automated source-patch generation; Next.js UI;
  live run against an actual external target (requires separate approval + configuration)

## Phase 7 — Real-World Application Intelligence & Autonomous Assessment  🟡 IN PROGRESS
- ✅ Multi-framework parser architecture (`frameworks/`): Python (AST, deep), Express/Node
  (structural call-parse), Go (structural, auth-conservative); honest coverage reporting
- ✅ Java/PHP **detected but not parsed** (no fabricated routes) — reported in coverage
- ✅ `auth_detectable` flag: router-level frameworks reported as inconclusive, not "missing auth"
- ✅ Autonomous orchestrator (`engines/orchestrator.py`): 13-step workflow, operator-gated
  validation, deterministic gate as final authority, writes via Phase 5 only
- ✅ Provenance: `origin` (real_target vs fixture) on findings + report `by_origin`/notice;
  seven-status taxonomy (observed/source_weakness/potential/runtime_reachable/
  runtime_unauthorized_confirmed/protected/inconclusive), badges==counts
- ✅ Operator-gated `POST /assessments/{id}/orchestrate` (audited, input-validated)
- ✅ 12 tests (frameworks: Express/Go/Python/coverage; orchestrator: unauth-block/propose-not-
  validate/approval-requires-operator/approved-confirms/discovery-integration/origin/API) —
  all **176 tests pass**. See `docs/PHASE7.md`.
- 🟡 Deep DB-op/serializer/service-to-service extraction (heuristic); remediation = recommendations
  + regression scaffolds (no automated source patching); Java/PHP/full-JS-AST parsers pending
- ⬜ Next.js dashboard UI; real-target validation run (requires separate operator approval/config)

## Black-box application discovery (authorized URL, no source upload)  ✅ IMPLEMENTED
- ✅ Gate-routed client (`blackbox/client.py`): every fetch via LiveHttpBackend (scope/SSRF/pinning/
  redirect/TLS/limits), read-only, zero calls on denial
- ✅ Crawler (same-scope BFS, bounded), JS bundle discovery + analysis, frontend route extraction
- ✅ API endpoint + method extraction (JS fetch/axios/config/strings), OpenAPI/Swagger parse,
  GraphQL endpoint detection (introspection noted as POST-only, not performed read-only)
- ✅ Auth/session observation (login forms, Set-Cookie, WWW-Authenticate, 401/403), tech fingerprint,
  sensitive-field detection, frontend→API mapping
- ✅ Application intelligence graph with provenance (directly_observed/runtime_verified/
  source_confirmed/inferred/unknown); templated endpoints stay inferred (no fabricated ids)
- ✅ Access-control prioritisation (warrants_testing + reasons); nothing labelled confirmed-vulnerable
- ✅ Operator-gated, audited `POST /assessments/{id}/blackbox` (base_url must be in authorized scope)
- ✅ **Authenticated, multi-persona discovery** (`personas.py`, `multi.py`, `compare.py`): credentials
  by env reference (never stored); per-persona isolated clients/sessions/evidence; before/after-auth
  comparison; cross-persona POTENTIAL signals (BFLA/missing-auth/excessive-exposure/BOLA-flag) that are
  never confirmed (Phase 6 only); operator-gated API persona support
- ✅ 15 tests (extractors, end-to-end discovery, scope-zero-call, crawler scope, report provenance,
  operator API, out-of-scope rejection; + authenticated/persona: diff-vs-anon, before/after, potential-
  only signals, session isolation, token redaction, multi-report, scope preserved, API)
- ✅ **Environment preflight** (`engines/preflight.py`): verifies DIRECT DNS + HTTPS via the unchanged
  LiveHttpBackend against neutral control hosts (never the target); real-target assessments are refused
  (503) on failure and never fall back to a proxy; `GET /ops/preflight` operator endpoint; +8 tests
  (suitable/unsuitable DNS/HTTPS, target-exclusion, no-target-contact, API 503 gating, fixture not gated,
  ops endpoint). Direct-egress deployment + costs documented in `docs/DEPLOYMENT.md`.
- ✅ **Single-URL cross-host discovery**: from one starting URL, inventory + classify every referenced
  host (relationship incl. co.za multi-part suffix; category cdn/auth/api/analytics/...); in-scope hosts
  crawled, **out-of-scope hosts discovered-but-NOT-contacted** (`requires_authorization`), gate enforced;
  confirmed vs inferred relationships; `discovered_hosts`/`hosts_requiring_authorization` in reports;
  +6 tests (classification, cross-host classify, out-of-scope-never-contacted, report, confirmed-vs-
  inferred, one-URL-sufficiency)
- ✅ Readiness review: cookie/session isolation (no cookie jar → no bleed; bearer-only noted as limit),
  cross-host redirect token drop, `refused_reason` redaction, **credential_status** (effective/
  ineffective/no_credentials — distinguishes expired creds from anonymous), per-signal exact
  `observations`, report classification separation (runtime_confirmed always empty); +6 tests; operator
  runbook documented — all **197 tests pass**
- ⬜ GraphQL introspection (authorized POST); deep request-body schema; real external-target run (requires
  explicit operator authorization + credentials — not performed)

## ASRI AI Orchestration (implemented in Phase 1)
- ✅ Provider interface + Offline/Claude/Modal/OpenAI-compatible providers
- ✅ **Config-driven model registry** (register/enable/disable/replace via JSON or runtime)
- ✅ **Provider factory** (credentials referenced by env-var name, never stored)
- ✅ Model router (config-driven resolution, priority, failure/timeout fallback, usage capture)
- ✅ Cross-model comparison (agreement/disagreement/assumptions/gaps/tests)
- ✅ Role prompts (authorized-security framing)
- ✅ Add-a-model documentation (`docs/ADD_A_MODEL.md`) + `models.example.json`
- ✅ Tests proving a new model registers without core changes (`tests/test_registry.py`)
- 🟡 Benchmark suite (interface + offline harness; real datasets pending)
- ⬜ Modal deployment files wired to live GPUs

## Phase 7 — Evidence, Reporting, Remediation (Engine G)
- 🟡 Evidence model + remediation engine skeleton
- ⬜ Executive + Technical report generation
- ⬜ Proposed patches (human review)

## Phase 8 — Retesting, Hardening, Deploy (Engine H)
- 🟡 Retest engine skeleton
- ⬜ Before/after comparison, regression detection
- ⬜ Security hardening, CI, structured logging in prod

## Dashboard (frontend)
- ⬜ Next.js scaffold
- ⬜ Overview, Assessments, Assets, Exposure map, Private API inventory
- ⬜ Attack-path graph, Findings, Evidence viewer, Remediation, Retest
- ⬜ AI Model Intelligence page (models, GPU, routing, benchmarks, agreement)
- ⬜ Usage / GPU cost monitoring, Audit history

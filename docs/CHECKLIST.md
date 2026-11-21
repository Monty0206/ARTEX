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

## Phase 6 — AI Orchestration (ASRI)

## Phase 6 — AI Orchestration (ASRI)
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

# Black-Box Application Discovery (authorized URL, no source upload)

The operator supplies an **authorized application URL** and ARTEX independently
discovers the externally observable application architecture — no source-code
upload is required for this primary workflow. Every HTTP fetch goes through the
gate-guarded `LiveHttpBackend`, so discovery inherits all existing controls.

## What works (tested against local servers)

| Capability | Module | Notes |
|------------|--------|-------|
| Same-scope crawling (BFS, bounded) | `engine` + `client` | follows only same-host links; out-of-scope links never fetched |
| JS bundle discovery + analysis | `engine`, `extract` | fetches `<script src>` bundles; extracts `fetch`/`axios`/config/API-string calls |
| Frontend route extraction | `extract` | React-Router `path:`/`<Route path>` |
| API endpoint + method identification | `engine`, `extract` | candidates from JS + OpenAPI; methods from call sites |
| Parameter/schema discovery (observable) | `extract.parse_openapi` | from OpenAPI/Swagger docs (params, summaries) |
| OpenAPI / Swagger discovery | `engine` | probes common doc paths; parses OpenAPI 3 / Swagger 2 |
| GraphQL endpoint discovery | `engine` | detects the endpoint; **introspection requires POST and is not performed in read-only discovery** |
| Authentication / session observation | `engine`, `fingerprint` | login forms, `Set-Cookie`, `WWW-Authenticate`, 401/403 behaviour |
| Technology fingerprinting | `fingerprint` | `Server`/`X-Powered-By`, framework cookies, React/Vue/Angular/Next markers, `<meta generator>` |
| Exposed config/metadata | `engine` | JSON docs, sensitive fields in public responses |
| Frontend→API relationship mapping | `graph` | page → bundle → endpoint edges |
| Application intelligence graph | `graph` | nodes/edges with provenance |
| Access-control prioritisation | `engine._prioritize` | flags user/admin/tenant/file/param/sensitive endpoints that **warrant** testing |

## Single-URL autonomous discovery (cross-host)

**One public starting URL is sufficient.** From it ARTEX crawls the in-scope
surface and **inventories every referenced host** (same- and cross-host), then
classifies each one's relationship and category **without being told the
application, API, service, bundle or auth URLs** — those are discovery outputs.

- **Relationship**: `same_host`, `subdomain`, `parent_domain`, `sibling_subdomain`
  (same registrable domain — multi-part public suffixes like `co.za` handled), or
  `third_party`.
- **Category** (third parties): `cdn`, `analytics`, `auth`, `api`, `fonts`,
  `payments`, `maps`, `social`, `unknown`.
- **Scope-gated contact (critical):** one starting URL is **not** permission to
  test every discovered host. The authorization gate decides what may be fetched.
  In-scope related hosts are crawled; **out-of-scope hosts are reported as
  discovered-but-NOT-contacted** with `requires_authorization: true` and are never
  queued or requested (the gate also refuses them before any network call).
- **Confirmed vs inferred:** a host ARTEX actually reached is `confirmed`
  (directly_observed); a host only *referenced* (out of scope) is `inferred`.
- The report's `discovered_hosts` + `hosts_requiring_authorization` list what was
  found and what needs explicit authorization (add to the assessment scope) before
  any request is sent.

> To assess the real example target, the operator creates an assessment whose
> scope contains `dovetail.co.za` (and any subdomains they authorize), then calls
> the black-box API with that one URL. ARTEX then discovers related hosts and
> reports any that fall outside the authorized scope without contacting them.
> **ARTEX has not contacted that URL during development** (no external target is
> contacted without explicit operator authorization).

## Authenticated, multi-persona discovery

The operator supplies **authorized test identities** as personas, each with a
credential **reference** (an env-var name), never a secret in the request or
report. An anonymous persona is always included.

- `personas.py` resolves each token from its env var at request time; tokens are
  only sent to in-scope hosts through `LiveHttpBackend` and are redacted from
  evidence.
- `multi.discover_personas` runs discovery **per persona with its own client**, so
  sessions and evidence are **isolated** (each client only ever sends its own
  token; no cross-persona bleed — tested).
- **Before/after authentication**: the report lists endpoints reachable
  anonymously vs only after authentication.
- `compare.compare_personas` compares the same endpoint across personas and emits
  **potential** access-control signals — missing authentication, **BFLA** (a
  non-admin persona reaching an admin endpoint that a lower-privilege persona is
  denied), **BOLA/IDOR** (object-scoped endpoints needing id-based validation),
  and **excessive data exposure**. A correctly-protected endpoint raises **no**
  signal. Every signal is `classification: "potential"` with
  `provenance: "runtime_observation"` and an explicit "requires Phase 6
  operator-approved validation" note — **nothing is confirmed here**.

Confirmation is performed **only** through the existing Phase 6 operator-approved
validation workflow (`verify_finding` / `ControlledWriteService`); black-box
discovery never invokes it automatically and never writes.

## Provenance (never overstated)

Every node/endpoint carries a provenance level:
`directly_observed` (ARTEX fetched it) > `runtime_verified` (persona-validated) >
`source_confirmed` (only with authorized source) > `inferred` (a JS string / doc,
not yet fetched) > `unknown`. Templated endpoints (e.g. `/api/orders/{id}`) stay
**inferred** — ARTEX never invents an id to probe them. Private backend
implementation is **not** claimed from external behaviour.

## Security (all preserved, nothing new granted)

Every fetch runs through `LiveHttpBackend`: deterministic authorization gate,
explicit scope, SSRF defenses (resolve → validate → pin), DNS/IP pinning,
redirect re-validation, TLS verification, response/redirect/timeout limits, and
sanitized evidence with integrity hashes. Read-only (GET/OPTIONS). A denied or
out-of-scope destination raises **before any network call** (zero calls). No
assessment begins automatically — the operator initiates it via the
**operator-authenticated, audited** `POST /assessments/{id}/blackbox` (the
`base_url` host must be in the assessment's authorized scope).

## Reporting

`report.build_report` explains what was discovered, which endpoints were
observed, which APIs came from frontend resources, what authentication was
observed, and which endpoints **warrant** deeper testing — while stating that
**nothing is a confirmed vulnerability** without correlated runtime validation,
and clearly separating `real_target` from `fixture` findings.

## What remains incomplete / requires more

- **Confirmation of any weakness** requires the Phase-6 runtime validation
  (operator-approved, persona-based) — black-box discovery only *prioritises*.
- **GraphQL schema** needs an authorized POST introspection (not done read-only).
- **Authenticated discovery** (endpoints behind login, per-persona surface) needs
  authorized test credentials supplied via secure references.
- **Source-confirmed** provenance needs the authorized-source workflow (Phase 7
  Stage A–B); black-box alone yields `directly_observed`/`inferred`.
- **Deep schema** (request bodies/field types) beyond OpenAPI is not inferred
  from responses.
- **No external target has been contacted.** All results here are from local
  test servers and labelled `origin='fixture'`. A real-target run requires the
  operator to configure scope + credentials and approve it.

## Real-world readiness statement

**Verified (local servers only):** unauthenticated discovery, authenticated
multi-persona discovery, per-persona session isolation, before/after-auth
comparison, cross-persona potential-signal generation (BFLA/missing-auth/
excessive-exposure/BOLA-flagging), scope enforcement with zero network calls on
denial, evidence provenance + token redaction, and the operator-gated API.

**NOT verified:** nothing has been run against a real external application. No
real-world vulnerability has been found or confirmed. Confirmation of any
potential signal requires the Phase 6 operator-approved runtime validation with
authorized test resources.

## Operator runbook — first authorized real assessment (exact steps)

1. **Authenticate as the operator**
   `POST /operator/login {username, password}` → use the returned bearer token
   (or cookie) on every call below.
2. **Create the assessment**
   `POST /assessments {name, targets:[{kind:"domain", value:"app.example.com"}]}`.
3. **Authorize it** (scope + intensity)
   `POST /assessments/{id}/authorize {approved_by, intensity:"validated"}`.
4. **Configure persona credentials server-side** — set environment variables on
   the ARTEX host, e.g. `export ARTEX_PERSONA_USER_A=<authorized test token>` and
   `export ARTEX_PERSONA_ADMIN=<authorized admin test token>`. The API only ever
   receives the env-var **names**, never the secrets.
5. **Run black-box discovery**
   ```
   POST /assessments/{id}/blackbox
   { "base_url": "https://app.example.com/",
     "origin": "real_target",
     "personas": [
       {"name":"user_a","credential_env":"ARTEX_PERSONA_USER_A","role":"user"},
       {"name":"admin","credential_env":"ARTEX_PERSONA_ADMIN","role":"admin"} ] }
   ```
   (`allow_http` stays false for real HTTPS targets.) Every request is
   scope-checked and SSRF/DNS-pin/TLS/redirect/limit protected.
6. **Review the result**: architecture (`what_arttex_discovered`/`application_graph`),
   endpoint inventory, `personas` (+ `credential_status`), `before_after_authentication`,
   and `potential_access_control_signals` (each with its exact `observations`).
7. **Approve Phase 6 validation only where warranted** — use the existing
   operator-approved validation workflow (`verify_finding` /
   `ControlledWriteService`) to confirm a specific signal with authorized test
   resources. Black-box never does this automatically.

Results carry `origin="real_target"`; potential signals still require Phase 6
confirmation. **No external assessment begins without this explicit operator call.**

## Readiness review findings (isolation & comparison)

- **Token isolation**: each persona uses its own client and only ever sends its
  own bearer token (tested, incl. no cross-persona bleed at the server).
- **Cookie/session isolation**: the transport uses a fresh connection per request
  with keep-alive disabled and **no cookie jar**, so `Set-Cookie` is never stored
  or resent — sessions cannot bleed across requests or personas (tested).
  *Limitation:* cookie-authenticated surface is therefore not covered (bearer
  tokens only); this is listed under `unknown_or_untested` in the report.
- **Redirect credential safety**: credentials are dropped on any cross-host
  redirect (tested at the black-box level too).
- **No token leakage**: tokens are redacted from evidence, never stored on the
  Exchange, absent from reports/audit, and `refused_reason` is now run through the
  redactor (tested).
- **Ineffective credentials vs anonymous**: a persona whose configured token does
  not unlock anything anonymous was denied is marked `credential_status:
  "ineffective"` (likely expired/invalid) and raised in `credential_warnings` —
  it is **not** silently treated as genuine anonymous access (tested).
- **Comparison accuracy**: signals are based on HTTP **status** and sensitive
  **field names**, never on response-body diffs, so dynamic fields/pagination/
  app-state do not create false positives. Persona differences alone are never a
  vulnerability; every signal is `classification:"potential"` and carries the
  exact per-persona `observations` supporting it. A correctly-protected admin
  endpoint produces no signal (tested).
- **Report separation**: `classification` separates direct observations, runtime
  observations, inferences, potential weaknesses, **runtime_confirmed (always
  empty in black-box)**, protected behaviour, and unknown/untested.

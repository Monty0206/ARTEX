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

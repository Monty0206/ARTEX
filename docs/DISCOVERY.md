# Phase 2 — Public Attack-Surface Discovery (Engine A)

A real, working discovery engine that maps an application's public surface within
**explicitly authorized scope**. Every probe passes the deterministic
authorization gate, is rate-limited, timeout-bounded, audited, and
evidence-recorded.

## What it does

| Stage | Probe | Intensity | Produces |
|-------|-------|-----------|----------|
| DNS | `resolve_dns` | passive | resolvable hosts (A/AAAA, CNAME) |
| Ports | `check_port` (TCP connect) | safe | open ports |
| HTTP | `http_fingerprint` (GET) | safe | server/headers/title/tech |
| TLS | `tls_info` (handshake) | safe | protocol/cipher/cert, weak-TLS flag |
| API docs | `fetch_path` (GET) | safe | exposed OpenAPI/Swagger/API-docs |
| Sensitive files | `fetch_path` (GET, metadata only) | safe | exposed `.git/config`, `.env`, etc. |

All probes are **read-only and non-mutating**. No exploitation, no
authentication, no credential attacks, no destructive testing. Sensitive-file
checks record **only metadata** (status, content-type, length, prefix hash) —
the private body is never downloaded or stored.

## Confidence classification (requirement 6)

| Observation | Confidence |
|-------------|-----------|
| 2xx on a sensitive path / API doc | `exposed` (confirmed public exposure) |
| 401/403 on such a path | `discovered` (suspected — exists but access-controlled) |
| Host resolves / port open / HTTP responds | `reachable` / `exposed` |
| AI (ASRI) hypothesis | never raised above its evidence; **never** `verified` |

## Safety & controls

- **Deterministic gate:** every probe calls `authorize()` first; a deny means the
  probe never runs. Proven by `tests/test_discovery.py`.
- **Scope enforcement:** out-of-scope hosts (including `extra_hosts` surfaced
  during discovery) are rejected and audited, never probed.
- **Passive by default:** set `intensity_cap: "passive"` for DNS-only; the
  assessment's Authorization intensity independently caps what may run.
- **Rate limits & timeouts:** global `max_requests` + per-host `min_interval_s`;
  per-request `request_timeout_s`. Hitting the cap ends the job with
  `status: "limited"`.
- **Audit:** every allow/deny decision is written to `audit_events`.
- **Evidence integrity:** each evidence row carries `source`, `observed_at`, and
  a `sha256`.

## API

```
POST /assessments/{id}/discovery      # start a job (requires prior authorization)
GET  /assessments/{id}/discovery      # list jobs
GET  /discovery/{job_id}              # job status + stats
GET  /discovery/{job_id}/assets       # discovered assets
GET  /discovery/{job_id}/findings     # findings + evidence
POST /discovery/{job_id}/analyze      # ASRI advisory analysis (never verifies)
```

Start-request body (all optional; safe defaults):
```json
{
  "subdomains": ["www","api","admin"],
  "ports": [80,443],
  "api_doc_paths": ["/openapi.json","/swagger.json"],
  "sensitive_paths": ["/.git/config","/.env"],
  "extra_hosts": [],
  "max_requests": 300,
  "min_interval_s": 0.0,
  "request_timeout_s": 5.0,
  "intensity_cap": "safe",
  "run_asri": false
}
```

The default **live** backend uses stdlib sockets/ssl + httpx. Tests and local
runs can inject `SyntheticProbeBackend` (FastAPI dependency override of
`get_probe_backend`) for deterministic, offline execution.

## ASRI integration

`run_asri: true` (or `POST /discovery/{id}/analyze`) runs the four-role ASRI
comparison over exposed/suspected findings for independent explanation and
suggested validation tests. Output is attached as `asri_analysis` evidence and
is **advisory only** — model agreement is never treated as proof and confidence
is never elevated to `verified`.

## Known limitations

- DNS is limited to stdlib resolution (A/AAAA + CNAME); no full record set, no
  passive-DNS/cert-transparency enumeration yet.
- CIDR scope entries are honored for authorization but not auto-enumerated
  host-by-host (noise control).
- Schema changes are applied via `create_all`; there is no migration tool yet,
  so a pre-existing dev SQLite DB from an earlier phase must be recreated
  (Postgres + Alembic migrations are a later-phase item).

"""Phase 7 — black-box application discovery tests (local servers only).

Proves crawling, JS/API extraction, OpenAPI/GraphQL discovery, auth observation,
schema extraction, graph provenance, scope enforcement (zero calls on denial),
and operator-gated API — all against a LOCAL server. No external target contacted;
results are labelled origin='fixture'.
"""
from __future__ import annotations

import datetime as dt
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.blackbox import BlackBoxClient, BlackBoxDiscoveryEngine, build_report
from artex.engines.blackbox import extract
from artex.engines.accesscontrol.verifier import LiveHttpBackend

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)

INDEX = """<!doctype html><html><head>
<meta name="generator" content="Acme SPA 2.0">
<script src="/static/app.js"></script></head>
<body><div data-reactroot>
<form action="/login" method="POST"><input name="user"><input name="pw" type="password"></form>
<a href="/dashboard">Dash</a><a href="https://evil.test/leak">x</a>
</body></html>"""

APP_JS = """
const api = {
  me: () => fetch('/api/me'),
  orders: (id) => fetch(`/api/orders/${id}`),
  admin: () => axios.get('/api/admin/users'),
};
const status = '/api/public/status';
const routes = [{ path: '/dashboard' }, { path: '/orders/:id' }];
"""

OPENAPI = {"openapi": "3.0.0", "info": {"title": "Acme API"},
           "paths": {"/api/me": {"get": {"summary": "current user"}},
                     "/api/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}}}}


class _H(BaseHTTPRequestHandler):
    def _send(self, code, ctype, body: bytes):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx/1.25"); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(self.path)            # type: ignore[attr-defined]
        p = self.path.split("?")[0]
        if p == "/":
            self._send(200, "text/html", INDEX.encode())
        elif p == "/static/app.js":
            self._send(200, "application/javascript", APP_JS.encode())
        elif p == "/openapi.json":
            self._send(200, "application/json", json.dumps(OPENAPI).encode())
        elif p == "/api/me":
            self._send(200, "application/json", json.dumps({"id": 1, "email": "a@b.com"}).encode())
        elif p == "/api/admin/users":
            self._send(403, "application/json", b'{"detail":"forbidden"}')
        elif p == "/api/public/status":
            self._send(200, "application/json", b'{"ok":true}')
        elif p == "/graphql":
            self._send(400, "application/json", b'{"errors":[{"message":"Must provide query"}]}')
        elif p == "/dashboard":
            self._send(200, "text/html", b"<html>dash</html>")
        else:
            self._send(404, "application/json", b'{"detail":"not found"}')

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    httpd.hits = []                                   # type: ignore[attr-defined]
    th = threading.Thread(target=httpd.serve_forever, daemon=True); th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()


def _client(port):
    scope = [ScopeEntry("ip", "127.0.0.1")]
    auth = AuthorizationRecord("o", NOW, "validated", status="authorized")
    backend = LiveHttpBackend(auth, scope, allow_http=True, allowed_ports={port}, now=NOW)
    return BlackBoxClient(backend), backend


# ---- pure extractors -------------------------------------------------------

def test_extractors_parse_real_html_and_js():
    assert "/static/app.js" in [u.rsplit("//", 1)[-1][len("x"):] or u for u in
                                 extract.extract_script_urls(INDEX, "http://h/")] or \
        any(u.endswith("/static/app.js") for u in extract.extract_script_urls(INDEX, "http://h/"))
    forms = extract.extract_forms(INDEX, "http://h/")
    assert forms and forms[0]["is_login"] is True
    cands = {c["path"] for c in extract.extract_api_candidates(APP_JS)}
    assert {"/api/me", "/api/admin/users", "/api/public/status"} <= cands
    assert "/dashboard" not in cands                  # frontend route, not an API endpoint
    assert "/dashboard" in extract.extract_frontend_routes(APP_JS)
    assert extract.parse_openapi(OPENAPI)[0]["path"] == "/api/me"


# ---- full discovery against a local server ---------------------------------

def test_blackbox_discovery_end_to_end(server):
    port = server.server_address[1]
    client, backend = _client(port)
    res = BlackBoxDiscoveryEngine().run(client, f"http://127.0.0.1:{port}/", origin="fixture")

    assert any(u.endswith("/static/app.js") for u in res.bundles)
    by_path = {e.path: e for e in res.endpoints}
    # directly observed endpoints
    assert by_path["/api/me"].auth_observed == "public"
    assert "email" in by_path["/api/me"].sensitive_fields
    assert by_path["/api/admin/users"].auth_observed == "protected"
    assert by_path["/api/public/status"].auth_observed == "public"
    assert by_path["/api/me"].provenance == "directly_observed"
    # templated endpoint stays inferred (no fabricated id)
    templated = [e for e in res.endpoints if "{" in e.path or "}" in e.path or ":" in e.path]
    assert templated and all(e.provenance == "inferred" for e in templated)
    # openapi + graphql discovered
    assert res.openapi and res.openapi["endpoint_count"] >= 1
    assert res.graphql and "introspection" in res.graphql["note"].lower()
    # fingerprint + auth flow observed
    assert any("nginx" in t for t in res.fingerprint["technologies"])
    assert any("react" in t for t in res.fingerprint["technologies"])
    assert res.auth_flow.get("login_form", "").endswith("/login")
    # prioritization
    assert by_path["/api/admin/users"].warrants_testing
    assert by_path["/api/me"].warrants_testing      # sensitive field + /users-ish? email field
    # provenance graph
    assert res.graph["provenance_counts"].get("directly_observed", 0) > 0


def test_blackbox_scope_enforcement_zero_calls_on_denial(server):
    port = server.server_address[1]
    client, backend = _client(port)
    # an out-of-scope URL is refused by the gate before any network call
    # (allowed port so the SCOPE check is what fires, not the port allowlist)
    ex = client.fetch(f"http://evil.test:{port}/leak")
    assert ex.refused is True and "scope" in (ex.refused_reason or "").lower()
    assert all("evil.test" not in u for (_m, u) in backend.calls)   # never contacted
    assert all("evil.test" not in h for h in server.hits)


def test_blackbox_crawler_does_not_follow_out_of_scope_links(server):
    port = server.server_address[1]
    client, backend = _client(port)
    res = BlackBoxDiscoveryEngine().run(client, f"http://127.0.0.1:{port}/", origin="fixture")
    # the external evil.test link in INDEX is never fetched
    assert all("evil.test" not in u for u in res.pages)
    assert all("evil.test" not in h for h in server.hits)


def test_blackbox_report_distinguishes_observed_vs_inferred_and_not_confirmed(server):
    port = server.server_address[1]
    client, _ = _client(port)
    res = BlackBoxDiscoveryEngine().run(client, f"http://127.0.0.1:{port}/", origin="fixture")
    rep = build_report(res)
    s = rep["summary"]
    assert s["endpoints_directly_observed"] >= 2 and s["endpoints_warranting_testing"] >= 1
    assert s["openapi"] is True and s["graphql"] is True
    assert "fixture" in rep["notice"] and "confirmed vulnerability" in rep["notice"].lower()
    assert "confirmation requires correlated runtime validation" in rep["not_verified"].lower()
    # no endpoint is asserted vulnerable anywhere in the report
    assert "vulnerable" not in json.dumps(rep["endpoints"]).lower()


# ---- operator-gated API ----------------------------------------------------

def test_blackbox_api_requires_operator_and_runs(client, server):
    from tests.test_operator_auth import _seed_accounts, _login
    port = server.server_address[1]
    _seed_accounts()
    r = client.post("/assessments", json={"name": "bb", "targets": [{"kind": "ip", "value": "127.0.0.1"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize",
                json={"approved_by": "owner@example.com", "intensity": "validated"})
    base = f"http://127.0.0.1:{port}/"
    # unauthenticated -> 401
    assert client.post(f"/assessments/{aid}/blackbox", json={"base_url": base}).status_code == 401
    h = _login(client, "operator", "op-pass-123")
    resp = client.post(f"/assessments/{aid}/blackbox",
                       json={"base_url": base, "origin": "fixture", "allow_http": True}, headers=h)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["summary"]["endpoints_directly_observed"] >= 2
    assert body["origin"] == "fixture"


def test_blackbox_api_rejects_out_of_scope_base_url(client):
    from tests.test_operator_auth import _seed_accounts, _login
    _seed_accounts()
    r = client.post("/assessments", json={"name": "bb2", "targets": [{"kind": "domain", "value": "example.com"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize", json={"approved_by": "o", "intensity": "validated"})
    h = _login(client, "operator", "op-pass-123")
    resp = client.post(f"/assessments/{aid}/blackbox",
                       json={"base_url": "https://evil.test/"}, headers=h)
    assert resp.status_code == 400   # base_url not in authorized scope

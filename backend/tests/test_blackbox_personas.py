"""Phase 7 — authenticated, multi-persona black-box discovery (local server only).

Proves: authenticated discovery with credential references, per-persona session
isolation, before/after-auth comparison, cross-persona access-control signals
(potential only), evidence provenance + token redaction, scope enforcement, and
the operator-gated API. No external target contacted; origin='fixture'.
"""
from __future__ import annotations

import datetime as dt
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.accesscontrol.verifier import LiveHttpBackend
from artex.engines.blackbox import build_multi_report, discover_personas
from artex.engines.blackbox.personas import DiscoveryPersona, anonymous

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)

INDEX = ('<!doctype html><html><head><script src="/static/app.js"></script></head>'
         '<body data-reactroot>app</body></html>')
APP_JS = """
fetch('/api/me'); fetch('/api/account'); axios.get('/api/admin/users');
fetch('/api/admin/broken'); const s = '/api/public/status';
"""


class _H(BaseHTTPRequestHandler):
    def _tok(self):
        h = self.headers.get("Authorization", "")
        return h[7:] if h.lower().startswith("bearer ") else None

    def _send(self, code, body: bytes, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx"); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        tok = self._tok()
        p = self.path.split("?")[0]
        self.server.auth_hits.append((p, tok))     # type: ignore[attr-defined]
        if p == "/":
            self._send(200, INDEX.encode(), "text/html")
        elif p == "/static/app.js":
            self._send(200, APP_JS.encode(), "application/javascript")
        elif p == "/api/public/status":
            self._send(200, b'{"ok":true}')
        elif p == "/api/me":
            self._send(200, json.dumps({"id": 1, "email": "u@x.com"}).encode()) if tok \
                else self._send(401, b'{"detail":"auth required"}')
        elif p == "/api/account":
            self._send(200, json.dumps({"email": "u@x.com", "ssn": "x"}).encode()) if tok \
                else self._send(401, b'{"detail":"auth required"}')
        elif p == "/api/admin/users":           # correctly protected: admin only
            if tok == "ADMIN-TOK":
                self._send(200, b'{"users":[]}')
            elif tok:
                self._send(403, b'{"detail":"forbidden"}')
            else:
                self._send(401, b'{"detail":"auth required"}')
        elif p == "/api/admin/broken":          # BFLA bug: any authenticated user
            self._send(200, b'{"admin":"data"}') if tok else self._send(401, b'{}')
        else:
            self._send(404, b'{"detail":"nf"}')

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    httpd.auth_hits = []                          # type: ignore[attr-defined]
    th = threading.Thread(target=httpd.serve_forever, daemon=True); th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()


def _backend(port):
    scope = [ScopeEntry("ip", "127.0.0.1")]
    auth = AuthorizationRecord("o", NOW, "validated", status="authorized")
    return LiveHttpBackend(auth, scope, allow_http=True, allowed_ports={port}, now=NOW)


def _personas(monkeypatch):
    monkeypatch.setenv("BB_USER_A", "A-TOK")
    monkeypatch.setenv("BB_ADMIN", "ADMIN-TOK")
    return [anonymous(),
            DiscoveryPersona("user_a", credential_env="BB_USER_A", role="user"),
            DiscoveryPersona("admin", credential_env="BB_ADMIN", role="admin")]


def test_authenticated_discovery_differs_from_anonymous(server, monkeypatch):
    port = server.server_address[1]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/",
                            _personas(monkeypatch), origin="fixture")

    def ep(name, path):
        return {e.path: e for e in mpr.per_persona[name]["result"].endpoints}.get(path)

    assert ep("anonymous", "/api/me").auth_observed == "protected"      # 401 without creds
    assert ep("user_a", "/api/me").auth_observed == "public"            # 200 with creds
    assert ep("user_a", "/api/me").provenance == "directly_observed"


def test_before_after_authentication(server, monkeypatch):
    port = server.server_address[1]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/",
                            _personas(monkeypatch), origin="fixture")
    ba = mpr.comparison["before_after"]
    assert "/api/public/status" in ba["reachable_anonymous"]
    assert "/api/me" in ba["reachable_only_authenticated"]
    assert "/api/account" in ba["reachable_only_authenticated"]


def test_cross_persona_signals_are_potential_only(server, monkeypatch):
    port = server.server_address[1]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/",
                            _personas(monkeypatch), origin="fixture")
    signals = mpr.comparison["signals"]
    types = {(s["type"], s["path"]) for s in signals}
    # BFLA on the broken admin endpoint (non-admin user_a got 200, anon denied)
    assert ("bfla", "/api/admin/broken") in types
    # correctly-protected admin endpoint must NOT raise a BFLA signal
    assert ("bfla", "/api/admin/users") not in types
    # excessive data exposure where sensitive fields are returned
    assert any(s["type"] == "excessive_data_exposure" for s in signals)
    # nothing is confirmed
    assert all(s["classification"] == "potential" for s in signals)
    assert all("Phase 6" in s["confirmation"] for s in signals)


def test_session_isolation_each_persona_sends_only_its_own_token(server, monkeypatch):
    port = server.server_address[1]
    personas = _personas(monkeypatch)
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/", personas, origin="fixture")
    # each persona's client is bound to exactly its own token
    assert mpr.per_persona["anonymous"]["client"].token is None
    assert mpr.per_persona["user_a"]["client"].token == "A-TOK"
    assert mpr.per_persona["admin"]["client"].token == "ADMIN-TOK"
    # the server never saw a token outside the known set (no cross-persona bleed)
    seen = {tok for (_p, tok) in server.auth_hits}
    assert seen <= {None, "A-TOK", "ADMIN-TOK"}
    # /api/me was hit by each persona with its OWN token
    me = {(p, t) for (p, t) in server.auth_hits if p == "/api/me"}
    assert ("/api/me", "A-TOK") in me and ("/api/me", "ADMIN-TOK") in me and ("/api/me", None) in me


def test_evidence_redacts_persona_tokens(server, monkeypatch):
    port = server.server_address[1]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/",
                            _personas(monkeypatch), origin="fixture")
    blob = json.dumps([ex.evidence for ex in mpr.per_persona["user_a"]["client"].exchanges])
    assert "A-TOK" not in blob and "ADMIN-TOK" not in blob        # tokens redacted/not leaked


def test_multi_report_shape_and_honesty(server, monkeypatch):
    port = server.server_address[1]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/",
                            _personas(monkeypatch), origin="fixture")
    rep = build_multi_report(mpr)
    assert set(rep["personas"]) == {"anonymous", "user_a", "admin"}
    assert rep["personas"]["user_a"]["authenticated"] is True
    assert rep["potential_access_control_signals"]["by_type"].get("bfla", 0) >= 1
    assert "potential" in rep["notice"].lower() and "phase 6" in rep["notice"].lower()
    assert "not claimed" in rep["notice"].lower()


def test_scope_enforcement_preserved_for_personas(server, monkeypatch):
    port = server.server_address[1]
    backend = _backend(port)
    personas = _personas(monkeypatch)
    # a persona client cannot reach out of scope (gate refuses before any call)
    from artex.engines.blackbox import BlackBoxClient
    c = BlackBoxClient(backend, token="A-TOK")
    ex = c.fetch(f"http://evil.test:{port}/x")
    assert ex.refused and "scope" in (ex.refused_reason or "").lower()
    assert all("evil.test" not in h for (h, _t) in server.auth_hits)


def test_api_multipersona_run(client, server, monkeypatch):
    from tests.test_operator_auth import _seed_accounts, _login
    port = server.server_address[1]
    monkeypatch.setenv("BB_USER_A", "A-TOK")
    monkeypatch.setenv("BB_ADMIN", "ADMIN-TOK")
    _seed_accounts()
    r = client.post("/assessments", json={"name": "bbp",
                    "targets": [{"kind": "ip", "value": "127.0.0.1"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize",
                json={"approved_by": "o", "intensity": "validated"})
    h = _login(client, "operator", "op-pass-123")
    resp = client.post(f"/assessments/{aid}/blackbox", headers=h, json={
        "base_url": f"http://127.0.0.1:{port}/", "origin": "fixture", "allow_http": True,
        "personas": [{"name": "user_a", "credential_env": "BB_USER_A"},
                     {"name": "admin", "credential_env": "BB_ADMIN", "role": "admin"}]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body["personas"]) == {"anonymous", "user_a", "admin"}
    assert "A-TOK" not in resp.text and "ADMIN-TOK" not in resp.text   # no secret in report

"""Phase 7 — first-real-target readiness review regression tests.

Closes the gaps found in the isolation/comparison review. Local servers only;
no external target contacted; origin='fixture'.
"""
from __future__ import annotations

import datetime as dt
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.accesscontrol.verifier import LiveHttpBackend
from artex.engines.blackbox import BlackBoxClient, build_multi_report, discover_personas
from artex.engines.blackbox.personas import DiscoveryPersona, anonymous

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
INDEX = '<html><head><script src="/static/app.js"></script></head><body>x</body></html>'
APP_JS = "fetch('/api/me');"


class _H(BaseHTTPRequestHandler):
    def _tok(self):
        h = self.headers.get("Authorization", "")
        return h[7:] if h.lower().startswith("bearer ") else None

    def _send(self, code, body: bytes, ctype="application/json", cookie=None):
        self.send_response(code); self.send_header("Content-Type", ctype)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Server", "nginx"); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        self.server.cookie_seen.append(self.headers.get("Cookie"))   # type: ignore[attr-defined]
        if p == "/":
            self._send(200, INDEX.encode(), "text/html")
        elif p == "/static/app.js":
            self._send(200, APP_JS.encode(), "application/javascript")
        elif p == "/set-cookie":
            self._send(200, b'{"ok":1}', cookie="sid=secret123; Path=/")
        elif p == "/check-cookie":
            self._send(200, b'{"ok":1}')
        elif p == "/api/me":
            if self._tok() == "GOOD":
                self._send(200, json.dumps({"id": 1, "email": "u@x.com"}).encode())
            else:
                self._send(401, b'{"detail":"auth required"}')
        else:
            self._send(404, b'{"detail":"nf"}')

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    httpd.cookie_seen = []                        # type: ignore[attr-defined]
    th = threading.Thread(target=httpd.serve_forever, daemon=True); th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()


def _backend(port):
    return LiveHttpBackend(AuthorizationRecord("o", NOW, "validated", status="authorized"),
                           [ScopeEntry("ip", "127.0.0.1")], allow_http=True,
                           allowed_ports={port}, now=NOW)


# ---- 1. cookies / session state are not carried (isolation) ----------------

def test_cookies_are_not_persisted_or_resent(server):
    port = server.server_address[1]
    client = BlackBoxClient(_backend(port), token="GOOD")
    client.fetch(f"http://127.0.0.1:{port}/set-cookie")      # server sets Set-Cookie
    client.fetch(f"http://127.0.0.1:{port}/check-cookie")    # must NOT carry it back
    # no request ever carried a Cookie header -> no session bleed within or across personas
    assert all(c is None for c in server.cookie_seen)


# ---- 2. cross-host redirect drops the persona token ------------------------

def test_cross_host_redirect_drops_persona_token():
    # pure fake transport: host A (in scope) 302 -> host B (in scope); token must
    # NOT be sent to B.
    calls = []

    def transport(method, url, headers):
        calls.append({"url": url, "headers": dict(headers)})
        if "a.example.com" in url:
            return (302, {"Location": "https://b.example.com/x"}, "")
        return (200, {}, {"ok": True})

    scope = [ScopeEntry("domain", "a.example.com"), ScopeEntry("domain", "b.example.com")]
    backend = LiveHttpBackend(AuthorizationRecord("o", NOW, "validated", status="authorized"),
                              scope, transport=transport, resolver=lambda h: ["93.184.216.34"],
                              now=NOW)
    client = BlackBoxClient(backend, token="SECRET-TOKEN")
    client.fetch("https://a.example.com/start")
    assert "Authorization" in calls[0]["headers"]        # sent to original host
    assert "Authorization" not in calls[1]["headers"]    # dropped on cross-host hop
    assert "SECRET-TOKEN" not in str(calls[1]["headers"])


# ---- 3. ineffective credentials are distinguished from anonymous -----------

def test_credential_status_distinguishes_expired_from_anonymous(server, monkeypatch):
    port = server.server_address[1]
    monkeypatch.setenv("BB_GOOD", "GOOD")
    monkeypatch.setenv("BB_BAD", "EXPIRED")              # server rejects this token
    personas = [anonymous(),
                DiscoveryPersona("good", credential_env="BB_GOOD"),
                DiscoveryPersona("bad", credential_env="BB_BAD")]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/", personas, origin="fixture")
    rep = build_multi_report(mpr)
    assert rep["personas"]["good"]["credential_status"] == "effective"
    assert rep["personas"]["bad"]["credential_status"] == "ineffective"   # not 'anonymous'
    assert rep["personas"]["anonymous"]["credential_status"] == "no_credentials"
    assert rep["credential_warnings"] and "bad" in rep["credential_warnings"][0]


# ---- 4. every signal carries the exact supporting observation --------------

def test_signals_include_exact_observations(server, monkeypatch):
    port = server.server_address[1]
    monkeypatch.setenv("BB_GOOD", "GOOD")
    personas = [anonymous(), DiscoveryPersona("good", credential_env="BB_GOOD")]
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/", personas, origin="fixture")
    # /api/me exposes an 'email' field only to the authenticated persona
    exp = [s for s in mpr.comparison["signals"]
           if s["type"] == "excessive_data_exposure" and s["path"] == "/api/me"]
    assert exp, "expected an excessive-data-exposure signal on /api/me"
    obs = exp[0]["observations"]
    assert obs["good"]["status"] == 200 and obs["anonymous"]["status"] == 401
    assert exp[0]["classification"] == "potential"


# ---- 5. refused_reason never leaks a secret --------------------------------

def test_refused_reason_is_sanitized():
    class _Raising:
        def request(self, m, u, t):
            raise RuntimeError("boom token=eyJhbGciOiJ.eyJzdWIiOiI.SflKxwRJSM trailing")
    ex = BlackBoxClient(_Raising()).fetch("http://x/")
    assert ex.refused is True
    assert "eyJhbGciOiJ.eyJzdWIiOiI.SflKxwRJSM" not in (ex.refused_reason or "")


# ---- 6. report separates confirmed vs potential vs unknown -----------------

def test_report_classification_separation(server, monkeypatch):
    port = server.server_address[1]
    monkeypatch.setenv("BB_GOOD", "GOOD")
    mpr = discover_personas(_backend(port), f"http://127.0.0.1:{port}/",
                            [anonymous(), DiscoveryPersona("good", credential_env="BB_GOOD")],
                            origin="fixture")
    rep = build_multi_report(mpr)
    c = rep["classification"]
    # black-box NEVER confirms a vulnerability
    assert c["runtime_confirmed_vulnerabilities"] == []
    assert rep["runtime_confirmed_vulnerabilities"]["count"] == 0
    assert "Phase 6" in rep["runtime_confirmed_vulnerabilities"]["note"]
    # unknown/untested is explicit, including the cookie limitation
    assert any("cookie" in n.lower() for n in c["unknown_or_untested"]["notes"])
    # direct vs inferred are separated
    assert isinstance(c["direct_observations"], list) and isinstance(c["inferences"], list)

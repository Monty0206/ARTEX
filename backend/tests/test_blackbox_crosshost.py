"""Phase 7 — single-URL autonomous cross-host discovery.

One starting URL -> ARTEX discovers same-host pages AND inventories/classifies
cross-host references (related subdomains, third-party API, CDN, auth provider),
while the authorization gate ensures OUT-OF-SCOPE hosts are reported-but-NOT-
contacted. Local servers only; no Dovetail-specific endpoints are hardcoded and
the real target is never contacted.
"""
from __future__ import annotations

import datetime as dt
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.accesscontrol.verifier import LiveHttpBackend
from artex.engines.blackbox import BlackBoxClient, BlackBoxDiscoveryEngine, build_report
from artex.engines.blackbox.hosts import classify_category, classify_relationship, registrable_domain

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)

# One page that references multiple hosts (same registrable domain + third parties).
INDEX = """<!doctype html><html><head>
<script src="https://cdn.jsdelivr.net/npm/lib@1/lib.min.js"></script>
<script src="/static/app.js"></script></head><body>
<a href="/app">App</a>
<a href="http://admin.myapp.test:__PORT__/panel">Admin</a>
<a href="https://auth0.com/authorize?client=x">Login</a>
API base: https://api.partner.test/v1/orders
</body></html>"""
APP_JS = "fetch('https://api.partner.test/v1/me'); fetch('/api/local/status');"


class _H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx"); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        self.server.hits.append((self.headers.get("Host"), p))   # type: ignore[attr-defined]
        if p == "/":
            html = INDEX.replace("__PORT__", str(self.server.server_address[1]))
            self._send(200, html.encode(), "text/html")
        elif p == "/static/app.js":
            self._send(200, APP_JS.encode(), "application/javascript")
        elif p in ("/app", "/panel"):
            self._send(200, b"<html>ok</html>", "text/html")
        elif p == "/api/local/status":
            self._send(200, b'{"ok":true}', "application/json")
        else:
            self._send(404, b'{"detail":"nf"}', "application/json")

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    httpd.hits = []                                 # type: ignore[attr-defined]
    th = threading.Thread(target=httpd.serve_forever, daemon=True); th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()


def _run(port):
    # Scope authorizes ONLY the starting registrable domain (and the loopback the
    # in-scope hosts resolve to for this local test). Third-party hosts are OUT of scope.
    scope = [ScopeEntry("domain", "myapp.test"), ScopeEntry("ip", "127.0.0.1")]
    backend = LiveHttpBackend(
        AuthorizationRecord("o", NOW, "validated", status="authorized"), scope,
        allow_http=True, allowed_ports={port}, resolver=lambda h: ["127.0.0.1"], now=NOW)
    client = BlackBoxClient(backend)
    res = BlackBoxDiscoveryEngine().run(
        client, f"http://app.myapp.test:{port}/", origin="fixture", scope=scope)
    return res, backend


# ---- host classification (incl. multi-part suffix co.za) -------------------

def test_host_classification():
    assert registrable_domain("app.dovetail.co.za") == "dovetail.co.za"
    assert classify_relationship("admin.myapp.test", "app.myapp.test") == "sibling_subdomain"
    assert classify_relationship("app.myapp.test", "app.myapp.test") == "same_host"
    assert classify_relationship("api.partner.test", "app.myapp.test") == "third_party"
    assert classify_category("cdn.jsdelivr.net") == "cdn"
    assert classify_category("auth0.com") == "auth"
    assert classify_category("api.partner.test") == "api"


# ---- single URL => cross-host discovery + scope-gated contact --------------

def test_single_url_discovers_and_classifies_related_hosts(server):
    port = server.server_address[1]
    res, backend = _run(port)
    hosts = {d.host: d for d in res.discovered_hosts}

    # same registrable domain, in scope, actually contacted
    assert hosts[f"app.myapp.test"].relationship == "same_host"
    assert hosts["admin.myapp.test"].relationship == "sibling_subdomain"
    assert hosts["admin.myapp.test"].in_scope is True and hosts["admin.myapp.test"].contacted is True

    # third-party hosts: discovered + classified, OUT of scope, NOT contacted
    for h, cat in [("api.partner.test", "api"), ("cdn.jsdelivr.net", "cdn"), ("auth0.com", "auth")]:
        assert hosts[h].relationship == "third_party"
        assert hosts[h].category == cat
        assert hosts[h].in_scope is False
        assert hosts[h].requires_authorization is True
        assert hosts[h].contacted is False and hosts[h].confirmed is False


def test_out_of_scope_hosts_are_never_contacted(server):
    port = server.server_address[1]
    res, backend = _run(port)
    contacted = {u for (_m, u) in backend.calls}
    for bad in ("partner.test", "jsdelivr.net", "auth0.com"):
        assert all(bad not in u for u in contacted)            # gate prevented contact
        assert all(bad not in (host or "") for (host, _p) in server.hits)


def test_report_lists_hosts_requiring_authorization(server):
    port = server.server_address[1]
    res, _ = _run(port)
    rep = build_report(res)
    need = set(rep["hosts_requiring_authorization"])
    assert {"api.partner.test", "cdn.jsdelivr.net", "auth0.com"} <= need
    assert "admin.myapp.test" not in need                      # in scope => no auth needed
    s = rep["summary"]
    assert s["related_hosts_discovered"] >= 4 and s["related_hosts_requiring_authorization"] >= 3
    assert s["third_party_hosts"] >= 3
    # a graph host node exists and is provenance-tagged
    host_nodes = [n for n in res.graph["nodes"] if n["kind"] == "host"]
    assert any(n["attrs"].get("requires_authorization") for n in host_nodes)


def test_confirmed_vs_inferred_host_relationships(server):
    port = server.server_address[1]
    res, _ = _run(port)
    hosts = {d.host: d for d in res.discovered_hosts}
    # contacted in-scope host => confirmed; out-of-scope reference => inferred (not confirmed)
    assert hosts["app.myapp.test"].confirmed is True
    assert hosts["api.partner.test"].confirmed is False


def test_one_url_is_sufficient_no_manual_endpoints(server):
    port = server.server_address[1]
    res, _ = _run(port)
    # starting from ONE url, ARTEX found pages, a bundle, a local API, and related hosts
    assert len(res.pages) >= 2                         # / and /app (and /panel) discovered by crawl
    assert any("app.js" in b for b in res.bundles)
    assert any(e.path == "/api/local/status" for e in res.endpoints)
    assert len(res.discovered_hosts) >= 4

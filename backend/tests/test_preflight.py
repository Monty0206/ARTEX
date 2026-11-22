"""Preflight environment-check tests (local servers only; no external/target contact)."""
from __future__ import annotations

import datetime as dt
import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.accesscontrol.verifier import LiveHttpBackend
from artex.engines.preflight import Preflight, PreflightResult, run_preflight

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
CTRL_HOST = "preflight.control"


class _TLS(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.end_headers(); self.wfile.write(b"<html>ok</html>")

    def log_message(self, *a):
        pass


@pytest.fixture
def tls_server(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
                    "-out", str(cert), "-days", "1", "-nodes", "-subj", f"/CN={CTRL_HOST}",
                    "-addext", f"subjectAltName=DNS:{CTRL_HOST}"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(str(cert), str(key))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _TLS)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield {"port": httpd.server_address[1], "cert": str(cert)}
    finally:
        httpd.shutdown()


def _ctrl_backend(server):
    scope = [ScopeEntry("domain", CTRL_HOST), ScopeEntry("ip", "127.0.0.1")]
    return LiveHttpBackend(AuthorizationRecord("preflight", NOW, "validated", status="authorized"),
                           scope, allow_http=False, allowed_ports={server["port"]},
                           resolver=lambda h: ["127.0.0.1"], verify=server["cert"], now=NOW)


# ---- suitable: real direct DNS + HTTPS via the unchanged LiveHttpBackend ----

def test_preflight_suitable_when_dns_and_https_work(tls_server):
    port = tls_server["port"]
    pf = Preflight(control_urls=[f"https://{CTRL_HOST}:{port}/"],
                   resolver=lambda h: ["127.0.0.1"], backend=_ctrl_backend(tls_server), now=NOW)
    r = pf.run()
    assert r.suitable is True
    c = r.checks[0]
    assert c["dns_ok"] is True and c["https_ok"] is True and "HTTP 200" in c["https_detail"]


# ---- unsuitable cases ------------------------------------------------------

def test_preflight_unsuitable_when_dns_fails():
    def boom(host):
        raise OSError("[Errno -2] Name or service not known")
    r = Preflight(control_urls=["https://example.com/"], resolver=boom, now=NOW).run()
    assert r.suitable is False
    assert r.checks[0]["dns_ok"] is False and r.checks[0]["https_ok"] is False


def test_preflight_unsuitable_when_https_fails(tls_server):
    # DNS "works" but the HTTPS connection fails (port not allowed -> BlockedDestination)
    scope = [ScopeEntry("domain", CTRL_HOST), ScopeEntry("ip", "127.0.0.1")]
    bad_backend = LiveHttpBackend(AuthorizationRecord("preflight", NOW, "validated", status="authorized"),
                                  scope, allow_http=False, allowed_ports={1},  # wrong port
                                  resolver=lambda h: ["127.0.0.1"], verify=tls_server["cert"], now=NOW)
    r = Preflight(control_urls=[f"https://{CTRL_HOST}:{tls_server['port']}/"],
                  resolver=lambda h: ["127.0.0.1"], backend=bad_backend, now=NOW).run()
    assert r.suitable is False
    assert r.checks[0]["dns_ok"] is True and r.checks[0]["https_ok"] is False


def test_preflight_never_uses_control_host_overlapping_target():
    r = Preflight(control_urls=["https://example.com/"], resolver=lambda h: ["93.184.216.34"],
                  target_host="example.com", now=NOW).run()
    assert r.checks[0].get("skipped") is True
    assert "target" in r.checks[0]["detail"]


def test_preflight_does_not_contact_target():
    # The target host is never placed in control_urls, so it is never resolved/fetched.
    seen = []
    def res(host):
        seen.append(host); return ["93.184.216.34"]
    Preflight(control_urls=["https://www.cloudflare.com/"], resolver=res,
              target_host="dovetail.co.za",
              backend=_StubBackend()).run()
    assert "dovetail.co.za" not in seen


class _StubBackend:
    def request(self, method, url, token):
        return 200, {}, "ok"


# ---- API gating: real_target blocked on failed preflight -------------------

def test_api_real_target_blocked_when_preflight_unsuitable(client):
    from artex.api.blackbox import get_preflight
    from artex.main import app
    from tests.test_operator_auth import _seed_accounts, _login

    _seed_accounts()
    r = client.post("/assessments", json={"name": "pf", "targets": [{"kind": "domain", "value": "dovetail.co.za"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize", json={"approved_by": "o", "intensity": "validated"})
    h = _login(client, "operator", "op-pass-123")

    unsuitable = PreflightResult(suitable=False, proxy_detected=True, reason="no direct egress")
    app.dependency_overrides[get_preflight] = lambda: (lambda target_host: unsuitable)
    try:
        resp = client.post(f"/assessments/{aid}/blackbox",
                           json={"base_url": "https://dovetail.co.za/", "origin": "real_target"},
                           headers=h)
        assert resp.status_code == 503
        assert resp.json()["detail"]["error"] == "environment_unsuitable_for_real_target"
    finally:
        app.dependency_overrides.pop(get_preflight, None)


def test_api_fixture_origin_not_gated_by_preflight(client):
    # Fixture runs (local servers) must NOT require the external preflight.
    from artex.api.blackbox import get_preflight
    from artex.main import app
    from tests.test_operator_auth import _seed_accounts, _login

    _seed_accounts()
    r = client.post("/assessments", json={"name": "pf2", "targets": [{"kind": "ip", "value": "127.0.0.1"}]})
    aid = r.json()["id"]
    client.post(f"/assessments/{aid}/authorize", json={"approved_by": "o", "intensity": "validated"})
    h = _login(client, "operator", "op-pass-123")

    called = {"n": 0}

    def counting_preflight():
        def _run(target_host):
            called["n"] += 1
            return PreflightResult(suitable=False, proxy_detected=False, reason="x")
        return _run
    app.dependency_overrides[get_preflight] = counting_preflight
    try:
        # no base_url host reachable, but the point is preflight is NOT consulted for fixture
        client.post(f"/assessments/{aid}/blackbox",
                    json={"base_url": "http://127.0.0.1:1/", "origin": "fixture", "allow_http": True},
                    headers=h)
        assert called["n"] == 0            # preflight not invoked for fixture origin
    finally:
        app.dependency_overrides.pop(get_preflight, None)


def test_ops_preflight_endpoint_requires_operator(client):
    from artex.api.blackbox import get_preflight
    from artex.main import app
    from tests.test_operator_auth import _seed_accounts, _login

    _seed_accounts()
    assert client.get("/ops/preflight").status_code == 401        # unauthenticated
    app.dependency_overrides[get_preflight] = lambda: (
        lambda target_host: PreflightResult(suitable=True, proxy_detected=False, reason="ok"))
    try:
        h = _login(client, "operator", "op-pass-123")
        resp = client.get("/ops/preflight", headers=h)
        assert resp.status_code == 200 and resp.json()["suitable"] is True
    finally:
        app.dependency_overrides.pop(get_preflight, None)

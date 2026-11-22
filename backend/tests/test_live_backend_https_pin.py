"""HTTPS resolver-pinning tests for LiveHttpBackend.

Uses a LOCAL synthetic HTTPS server (127.0.0.1) with a self-signed test cert for
the hostname `artex.test`; the client trusts that cert explicitly (verification is
never disabled). No external targets are contacted.

Proves: the connection goes to the pinned IP (not DNS), SNI carries the original
hostname, certificate hostname verification succeeds for the right hostname and
fails for the wrong one, DNS rebinding and out-of-scope redirects stay blocked,
and rejected destinations produce zero network calls.
"""
from __future__ import annotations

import datetime as dt
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.accesscontrol.verifier import (
    BlockedDestination,
    LiveHttpBackend,
    ScopeRefused,
)

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
HOSTNAME = "artex.test"


def _auth():
    return AuthorizationRecord(approved_by="o", approved_at=NOW, intensity="validated",
                               status="authorized")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)                 # type: ignore[attr-defined]
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.test/x")
            self.end_headers()
            return
        if self.path == "/big":
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
            self.wfile.write(b"x" * 5000); return
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *a):
        pass


@pytest.fixture
def https_server(tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
         "-out", str(cert), "-days", "1", "-nodes", "-subj", f"/CN={HOSTNAME}",
         "-addext", f"subjectAltName=DNS:{HOSTNAME}"],
        check=True, capture_output=True)

    sni_seen: list[str | None] = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))

    def _sni(sock, name, context):
        sni_seen.append(name)
    ctx.sni_callback = _sni

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.hits = []                                        # type: ignore[attr-defined]
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        yield {"port": httpd.server_address[1], "cert": str(cert),
               "sni_seen": sni_seen, "hits": httpd.hits}
    finally:
        httpd.shutdown()


def _backend(server, scope, resolver, **kw):
    return LiveHttpBackend(_auth(), scope, resolver=resolver, allow_http=False,
                           allowed_ports={server["port"]}, verify=server["cert"],
                           now=NOW, **kw)


# ---- success: pin to IP, SNI = hostname, cert verified ---------------------

def test_https_pins_to_ip_preserves_sni_and_verifies_cert(https_server, monkeypatch):
    port = https_server["port"]
    scope = [ScopeEntry("domain", HOSTNAME), ScopeEntry("ip", "127.0.0.1")]

    # Track real DNS: the hostname must NEVER be resolved via the system during
    # connection establishment (we connect to the pinned IP literal).
    real_gai = socket.getaddrinfo
    resolved_hosts = []

    def _track_gai(host, *a, **k):
        resolved_hosts.append(host)
        return real_gai(host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", _track_gai)

    b = _backend(https_server, scope, resolver=lambda h: ["127.0.0.1"])
    status, headers, body = b.request("GET", f"https://{HOSTNAME}:{port}/data", None)

    assert status == 200 and body == {"ok": True}
    assert b.last_meta["pinned_ip"] == "127.0.0.1"         # connected to the pinned IP
    assert https_server["sni_seen"] == [HOSTNAME]          # SNI carried the hostname
    assert HOSTNAME not in resolved_hosts                  # no second DNS for the hostname


# ---- cert hostname verification fails for the wrong hostname ---------------

def test_https_cert_hostname_mismatch_fails(https_server):
    port = https_server["port"]
    # Scope a different hostname that maps (via resolver) to the same server IP;
    # the cert is for artex.test, so verification against 'wrong.test' must fail.
    scope = [ScopeEntry("domain", "wrong.test"), ScopeEntry("ip", "127.0.0.1")]
    b = _backend(https_server, scope, resolver=lambda h: ["127.0.0.1"])
    with pytest.raises(Exception) as exc:
        b.request("GET", f"https://wrong.test:{port}/data", None)
    # a TLS verification error, not a gate refusal
    assert not isinstance(exc.value, (ScopeRefused, BlockedDestination))
    assert "certificate" in str(exc.value).lower() or "verify" in str(exc.value).lower() \
        or "hostname" in str(exc.value).lower() or "ssl" in str(exc.value).lower()


# ---- rebinding + out-of-scope redirect remain blocked ----------------------

def test_https_rebinding_to_private_ip_blocked_no_contact(https_server):
    port = https_server["port"]
    scope = [ScopeEntry("domain", HOSTNAME)]               # no ip scope
    b = _backend(https_server, scope, resolver=lambda h: ["10.0.0.5"])  # private
    with pytest.raises(BlockedDestination):
        b.request("GET", f"https://{HOSTNAME}:{port}/data", None)
    assert https_server["hits"] == []                      # server never contacted


def test_https_out_of_scope_redirect_blocked(https_server):
    port = https_server["port"]
    scope = [ScopeEntry("domain", HOSTNAME), ScopeEntry("ip", "127.0.0.1")]
    b = _backend(https_server, scope, resolver=lambda h: ["127.0.0.1"])
    # server replies 302 -> https://evil.test/x which is out of scope
    with pytest.raises(ScopeRefused):
        b.request("GET", f"https://{HOSTNAME}:{port}/redirect", None)
    # the redirect hop to evil.test is re-validated and refused; evil never contacted
    assert https_server["hits"] == ["/redirect"]
    assert b.calls[-1][1].endswith("/redirect")            # last successful hop was in-scope


# ---- rejected destination => zero network calls (server never hit) ---------

def test_https_rejected_destination_zero_calls(https_server):
    port = https_server["port"]
    scope = [ScopeEntry("domain", HOSTNAME), ScopeEntry("ip", "127.0.0.1")]
    b = _backend(https_server, scope, resolver=lambda h: ["127.0.0.1"])
    with pytest.raises(ScopeRefused):
        b.request("GET", f"https://out-of-scope.test:{port}/data", None)
    assert https_server["hits"] == []


def test_https_response_size_limit_enforced(https_server):
    port = https_server["port"]
    scope = [ScopeEntry("domain", HOSTNAME), ScopeEntry("ip", "127.0.0.1")]
    b = _backend(https_server, scope, resolver=lambda h: ["127.0.0.1"], max_bytes=100)
    with pytest.raises(BlockedDestination):
        b.request("GET", f"https://{HOSTNAME}:{port}/big", None)

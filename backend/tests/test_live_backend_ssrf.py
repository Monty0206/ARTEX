"""Security review of LiveHttpBackend (SSRF-class defenses).

No external targets are contacted: the DNS resolver and HTTP transport are
injected, and the one real-transport test uses a local synthetic server on
127.0.0.1 (explicitly authorized via an ip scope entry).
"""
from __future__ import annotations

import datetime as dt
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from artex.authorization import AuthorizationRecord, ScopeEntry
from artex.engines.accesscontrol.verifier import (
    AccessControlVerifier,
    BlockedDestination,
    LiveHttpBackend,
    Persona,
    ScopeRefused,
)

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)


def _auth(intensity="validated", status="authorized"):
    return AuthorizationRecord(approved_by="o", approved_at=NOW, intensity=intensity, status=status)


class _Transport:
    """Records every call (method, url, headers). `responder` maps url->resp."""
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __call__(self, method, url, headers):
        self.calls.append({"method": method, "url": url, "headers": dict(headers)})
        return self.responder(url)

    @property
    def urls(self):
        return [c["url"] for c in self.calls]


def _public(_host):          # resolver: everything public
    return ["93.184.216.34"]


DOMAIN = [ScopeEntry("domain", "example.com")]


# ---- 1. redirects cannot leave scope --------------------------------------

def test_redirect_outside_scope_is_blocked_with_no_call_to_target():
    t = _Transport(lambda url: (302, {"Location": "https://evil.com/x"}, "")
                   if "example.com" in url else (200, {}, {"id": 1}))
    b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=_public, now=NOW)
    with pytest.raises(ScopeRefused):
        b.request("GET", "https://example.com/start", "tok")
    assert all("evil.com" not in u for u in t.urls)      # evil.com never fetched
    assert t.urls == ["https://example.com/start"]       # only the in-scope hop ran


# ---- 2. DNS rebinding / private IPs cannot be reached ---------------------

def test_dns_rebinding_to_private_ip_blocked_no_call():
    t = _Transport(lambda url: (200, {}, {}))
    rebind = lambda host: ["10.0.0.5"]                   # in-scope name -> private IP
    b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=rebind, now=NOW)
    with pytest.raises(BlockedDestination):
        b.request("GET", "https://example.com/x", "tok")
    assert t.calls == []                                 # zero network calls


def test_metadata_and_loopback_addresses_blocked():
    t = _Transport(lambda url: (200, {}, {}))
    for bad in (["169.254.169.254"], ["127.0.0.1"], ["::1"], ["0.0.0.0"]):
        b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=lambda h, v=bad: v, now=NOW)
        with pytest.raises(BlockedDestination):
            b.request("GET", "https://example.com/x", "tok")
    assert t.calls == []


def test_private_ip_in_scope_reachable():
    # A private IP is reachable ONLY because the operator explicitly scoped it.
    t = _Transport(lambda url: (200, {}, {"ok": True}))
    scope = [ScopeEntry("ip", "10.0.0.5")]
    b = LiveHttpBackend(_auth(), scope, transport=t, resolver=lambda h: ["10.0.0.5"],
                        allowed_ports={8080}, now=NOW)
    status, _, _ = b.request("GET", "https://10.0.0.5:8080/x", "tok")
    assert status == 200 and len(t.calls) == 1


# ---- 3. scheme / port / method / host checked on every connection ---------

@pytest.mark.parametrize("url,exc", [
    ("https://example.com:22/x", BlockedDestination),     # port not allowed
    ("ftp://example.com/x", BlockedDestination),          # scheme not allowed
    ("http://example.com/x", BlockedDestination),         # http disabled by default
    ("https:///x", BlockedDestination),                   # no host
])
def test_scheme_port_host_checks_block_with_no_call(url, exc):
    t = _Transport(lambda u: (200, {}, {}))
    b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=_public, now=NOW)
    with pytest.raises(exc):
        b.request("GET", url, "tok")
    assert t.calls == []


def test_write_methods_rejected_use_phase5_instead():
    t = _Transport(lambda u: (200, {}, {}))
    b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=_public, now=NOW)
    for m in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(BlockedDestination):
            b.request(m, "https://example.com/x", "tok")
    assert t.calls == []


# ---- 4. credentials not forwarded across a redirect to another host -------

def test_credentials_dropped_on_cross_host_redirect():
    scope = [ScopeEntry("domain", "a.example.com"), ScopeEntry("domain", "b.example.com")]

    def responder(url):
        if "a.example.com" in url:
            return (302, {"Location": "https://b.example.com/landing"}, "")
        return (200, {}, {"ok": True})

    t = _Transport(responder)
    b = LiveHttpBackend(_auth(), scope, transport=t, resolver=_public, now=NOW)
    b.request("GET", "https://a.example.com/start", "SECRET-TOKEN")

    assert len(t.calls) == 2
    assert "Authorization" in t.calls[0]["headers"]          # sent to original host
    assert "Authorization" not in t.calls[1]["headers"]      # dropped on cross-host hop
    # and the token value never leaked to the second host
    assert "SECRET-TOKEN" not in str(t.calls[1]["headers"])


def test_credentials_kept_on_same_host_redirect():
    def responder(url):
        return (302, {"Location": "https://example.com/next"}, "") if url.endswith("/start") \
            else (200, {}, {})
    t = _Transport(responder)
    b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=_public, now=NOW)
    b.request("GET", "https://example.com/start", "TOK")
    assert "Authorization" in t.calls[1]["headers"]          # same host keeps creds


# ---- 5. limits: too many redirects -----------------------------------------

def test_redirect_limit_enforced():
    # always redirect within scope -> must stop at max_redirects
    t = _Transport(lambda url: (302, {"Location": "https://example.com/next"}, ""))
    b = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=_public, max_redirects=3, now=NOW)
    with pytest.raises(BlockedDestination):
        b.request("GET", "https://example.com/start", "tok")
    assert len(t.calls) == 4          # initial + 3 redirects, then blocked


# ---- 6. evidence records destination, method, redirect history, decision --

def test_evidence_records_destination_and_redirect_history():
    scope = [ScopeEntry("domain", "a.example.com"), ScopeEntry("domain", "b.example.com")]
    t = _Transport(lambda url: (302, {"Location": "https://b.example.com/x"}, "")
                   if "a.example.com" in url else (200, {}, {"id": 1}))
    b = LiveHttpBackend(_auth(), scope, transport=t, resolver=_public, now=NOW)
    v = AccessControlVerifier(b)
    r = v.cross_user_bola("GET", "https://a.example.com/orders/1", Persona("user_b", "TOK"))
    dest = r.evidence["destination"]
    assert dest["method"] == "GET"
    assert "b.example.com" in dest["final_url"]
    assert dest["authorization_decision"] == "allow"
    hist = dest["redirect_history"]
    assert len(hist) == 2
    assert hist[0]["creds_sent"] is True and hist[1]["creds_sent"] is False
    assert all("status" in h and "pinned_ip" in h for h in hist)
    assert "TOK" not in str(r.evidence)          # token never stored


# ---- 7. rejected destinations => zero network calls (gate still runs) ------

def test_gate_still_runs_and_rejection_makes_zero_calls():
    t = _Transport(lambda u: (200, {}, {}))
    # out of scope
    b1 = LiveHttpBackend(_auth(), DOMAIN, transport=t, resolver=_public, now=NOW)
    with pytest.raises(ScopeRefused):
        b1.request("GET", "https://evil.com/x", "tok")
    # no authorization
    b2 = LiveHttpBackend(None, DOMAIN, transport=t, resolver=_public, now=NOW)
    with pytest.raises(ScopeRefused):
        b2.request("GET", "https://example.com/x", "tok")
    # intensity too low
    b3 = LiveHttpBackend(_auth(intensity="safe"), DOMAIN, transport=t, resolver=_public, now=NOW)
    with pytest.raises(ScopeRefused):
        b3.request("GET", "https://example.com/x", "tok")
    assert t.calls == []


# ---- real local synthetic server: pinning, limits, loopback-when-scoped ----

class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/big":
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
            self.wfile.write(b"x" * 5000)
        else:
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(b'{"ok": true}')

    def log_message(self, *a):
        pass


@pytest.fixture
def local_server():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()


def test_real_transport_against_local_server_loopback_scoped(local_server):
    port = local_server
    scope = [ScopeEntry("ip", "127.0.0.1")]
    b = LiveHttpBackend(_auth(), scope, allow_http=True, allowed_ports={port}, now=NOW)
    status, headers, body = b.request("GET", f"http://127.0.0.1:{port}/data", None)
    assert status == 200 and isinstance(body, dict) and body["ok"] is True
    assert b.last_meta["pinned_ip"] == "127.0.0.1"


def test_real_transport_enforces_response_size_limit(local_server):
    port = local_server
    scope = [ScopeEntry("ip", "127.0.0.1")]
    b = LiveHttpBackend(_auth(), scope, allow_http=True, allowed_ports={port},
                        max_bytes=100, now=NOW)
    with pytest.raises(BlockedDestination):
        b.request("GET", f"http://127.0.0.1:{port}/big", None)

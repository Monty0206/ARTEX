"""Runtime access-control verification with controlled test personas.

Read-only by default: GET-based checks for missing-auth, BOLA (cross-user),
BFLA (user->admin) and excessive exposure, each producing sanitized (redacted)
request/response evidence.

Write probing (does the target wrongly allow an unauthorized write to a
disposable record?) is NOT done directly here — it is routed through the Phase 5
`ControlledWriteService` via `HttpWriteExecutor`, so every ARTEX write passes the
deterministic gate (approved non-production env, ARTEX-created disposable
resource, operator grant + fresh confirmation). This verifier never bypasses it.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable, Protocol

from ...authorization import Action, AuthorizationRecord, ScopeEntry, authorize, in_scope
from ...evidence.redaction import capture_and_redact, redact_url


def _attach_destination_meta(evidence: dict, backend) -> dict:
    """Merge the live backend's connection metadata (actual destination, method,
    redirect history, pinned IPs, authorization decision) into the evidence, with
    URLs sanitized. No-op for backends without `last_meta` (e.g. synthetic)."""
    meta = getattr(backend, "last_meta", None)
    if not meta:
        return evidence
    evidence["destination"] = {
        "method": meta.get("method"),
        "final_url": redact_url(str(meta.get("final_url", ""))),
        "pinned_ip": meta.get("pinned_ip"),
        "authorization_decision": meta.get("authorization_decision"),
        "redirect_history": [
            {"url": redact_url(str(h.get("url", ""))), "pinned_ip": h.get("pinned_ip"),
             "status": h.get("status"), "creds_sent": h.get("creds_sent"),
             "decision": h.get("decision")}
            for h in meta.get("redirect_history", [])
        ],
    }
    return evidence


@dataclass
class Persona:
    name: str                      # anonymous | user_a | user_b | admin | owner
    token: str | None = None       # bearer token (None = unauthenticated)
    token_env: str | None = None   # NAME of env var holding the token (preferred for live)
    role: str = "user"

    @property
    def resolved_token(self) -> str | None:
        if self.token is not None:
            return self.token
        if self.token_env:
            return os.environ.get(self.token_env)
        return None


class HttpBackend(Protocol):
    def request(self, method: str, url: str, token: str | None) -> tuple[int, dict, object]:
        """Return (status, headers, body). Synthetic in tests; live via httpx."""
        ...


class SyntheticHttpBackend:
    """Backend driven by a responder function encoding the target's behaviour."""

    def __init__(self, responder: Callable[[str, str, str | None], tuple[int, dict, object]]):
        self._responder = responder
        self.calls: list[tuple[str, str, str | None]] = []

    def request(self, method, url, token):
        self.calls.append((method, url, token))
        return self._responder(method, url, token)


@dataclass
class VerificationResult:
    scenario: str
    persona: str
    method: str
    url: str
    status: int
    unauthorized_access: bool
    evidence: dict = field(default_factory=dict)     # redacted request/response
    note: str = ""
    error: bool = False                              # True => runtime test inconclusive

    @property
    def reachable(self) -> bool:
        return not self.error and isinstance(self.status, int) and self.status > 0


def _record(backend: HttpBackend, scenario: str, persona: Persona, method: str, url: str,
            *, unauthorized_when, note: str = "") -> VerificationResult:
    status, headers, body = backend.request(method, url, persona.resolved_token)
    evidence = capture_and_redact(
        {"method": method, "url": url,
         "headers": {"Authorization": f"Bearer {persona.resolved_token}"} if persona.resolved_token else {}},
        {"status": status, "headers": headers, "body": body},
    )
    _attach_destination_meta(evidence, backend)
    return VerificationResult(
        scenario=scenario, persona=persona.name, method=method, url=url, status=status,
        unauthorized_access=unauthorized_when(status, body), evidence=evidence, note=note,
    )


class AccessControlVerifier:
    def __init__(self, backend: HttpBackend):
        self.backend = backend

    def _2xx(self, status, body):
        return 200 <= status < 300

    def no_auth(self, method: str, url: str) -> VerificationResult:
        """Anonymous access to a protected resource."""
        return _record(self.backend, "no_authentication", Persona("anonymous"), method, url,
                       unauthorized_when=self._2xx,
                       note="2xx for an unauthenticated caller => missing authentication")

    def cross_user_bola(self, method: str, url: str, attacker: Persona) -> VerificationResult:
        """One user accessing another user's object (expects 403/404)."""
        return _record(self.backend, "bola_cross_user", attacker, method, url,
                       unauthorized_when=self._2xx,
                       note="2xx when fetching another user's object => BOLA/IDOR")

    def ordinary_to_admin_bfla(self, method: str, url: str, ordinary: Persona) -> VerificationResult:
        """Ordinary user reaching admin-only functionality (expects 403)."""
        return _record(self.backend, "bfla_user_to_admin", ordinary, method, url,
                       unauthorized_when=self._2xx,
                       note="2xx for a non-admin on an admin route => BFLA")

    def excessive_exposure(self, method: str, url: str, persona: Persona,
                           sensitive_fields: list[str]) -> VerificationResult:
        status, headers, body = self.backend.request(method, url, persona.resolved_token)
        leaked = []
        if isinstance(body, dict):
            leaked = [f for f in sensitive_fields if f in body]
        ev = capture_and_redact(
            {"method": method, "url": url,
             "headers": {"Authorization": f"Bearer {persona.resolved_token}"} if persona.resolved_token else {}},
            {"status": status, "headers": headers, "body": body})
        _attach_destination_meta(ev, self.backend)
        return VerificationResult(
            "excessive_exposure", persona.name, method, url, status,
            unauthorized_access=bool(leaked and 200 <= status < 300),
            evidence=ev, note=f"sensitive fields present: {leaked}" if leaked else "none")

    def legitimate(self, method: str, url: str, authorized: Persona) -> VerificationResult:
        """Control case: the correctly authorized principal still succeeds."""
        r = _record(self.backend, "legitimate_access", authorized, method, url,
                    unauthorized_when=lambda s, b: False,
                    note="control: authorized access should succeed (2xx)")
        return r


class ScopeRefused(RuntimeError):
    """Raised when a live request is refused by the deterministic gate before any
    network call is made."""


class BlockedDestination(ScopeRefused):
    """Raised for an SSRF-class block (scheme/port/method/private-IP/redirect)
    before any network call is made. Subclasses ScopeRefused so callers that
    catch ScopeRefused still handle it."""


READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_REDIRECT_CODES = {301, 302, 303, 307, 308}
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit


def _socket_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None)
    return sorted({i[4][0] for i in infos})


def _ip_blocked(ip_str: str) -> bool:
    """True if the IP is private/reserved and must not be contacted unless the
    scope explicitly authorizes it."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


class LiveHttpBackend:
    """Gate-guarded, SSRF-resistant live HTTP backend for runtime verification
    against a real, explicitly authorized target.

    Every connection (including each redirect hop) must pass, in order, BEFORE any
    network call:
      1. HTTP method allowlist — read-only (GET/HEAD/OPTIONS). Writes must go
         through the Phase 5 ControlledWriteService, never this backend.
      2. Scheme allowlist (https; http only if `allow_http`).
      3. Port allowlist.
      4. The deterministic authorization gate (non-mutating `validated` read):
         host in scope, authorization active/unexpired, intensity granted.
      5. DNS resolution + IP validation: the host is resolved and every candidate
         address is checked; private/loopback/link-local/reserved addresses are
         refused unless an ip/cidr scope entry explicitly contains them (this
         defeats DNS rebinding — the validated IP is pinned for the connection).

    Redirects are followed manually, bounded by `max_redirects`; each hop is
    re-validated the same way, and credentials are sent ONLY to the original host
    (dropped on any cross-host redirect). Response size, timeout and connection
    limits are enforced. `last_meta` records the actual destination, method,
    redirect history, pinned IPs and authorization decisions for the evidence.

    The transport and resolver are injectable, so tests make no external calls.
    """

    def __init__(self, auth: AuthorizationRecord | None, scope: list[ScopeEntry],
                 *, transport=None, resolver=None, allow_http: bool = False,
                 allowed_ports=None, max_redirects: int = 5,
                 max_bytes: int = 1_000_000, timeout: float = 15.0,
                 verify=True, now=None):
        self.auth = auth
        self.scope = scope
        self._verify = verify          # CA bundle path / bool / SSLContext; NEVER False in prod
        self._transport = transport or self._httpx_transport
        # A placeholder public resolver keeps injected-transport tests hermetic
        # (no DNS). A real resolver is used only with the default live transport.
        if resolver is not None:
            self._resolver = resolver
        elif transport is not None:
            self._resolver = lambda h: ["93.184.216.34"]  # public placeholder, no network
        else:
            self._resolver = _socket_resolver
        self.allow_http = allow_http
        self.allowed_ports = set(allowed_ports or {80, 443, 8080, 8443})
        self.max_redirects = max_redirects
        self.max_bytes = max_bytes
        self.timeout = timeout
        self._now = now
        self.calls: list[tuple[str, str]] = []
        self.last_meta: dict | None = None
        self._pending_pin: str | None = None

    # ---- per-connection guard (no network call) ----------------------------

    def _guard(self, method: str, url: str) -> tuple[str, int]:
        """Validate a single destination. Returns (pinned_ip, status_unused).
        Raises BlockedDestination/ScopeRefused with NO network call on failure."""
        if method.upper() not in READ_METHODS:
            raise BlockedDestination(
                f"method '{method}' not allowed (read-only; use ControlledWriteService)")
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        allowed_schemes = {"https"} | ({"http"} if self.allow_http else set())
        if scheme not in allowed_schemes:
            raise BlockedDestination(f"scheme '{scheme}' not allowed")
        host = parts.hostname
        if not host:
            raise BlockedDestination("no host in URL")
        port = parts.port or (443 if scheme == "https" else 80)
        if port not in self.allowed_ports:
            raise BlockedDestination(f"port {port} not allowed")

        # Deterministic authorization gate (unchanged): non-mutating validated read.
        decision = authorize(
            Action(description="ac runtime read-validation", target=url,
                   intensity="validated", mutating=False),
            self.auth, self.scope, now=self._now)
        if not decision.allowed:
            raise ScopeRefused(decision.reason)

        # DNS resolution + IP validation (anti-rebinding): pin a validated IP.
        ip_scope = [e for e in self.scope if e.kind in ("ip", "cidr")]
        addrs = self._resolver(host)
        if not addrs:
            raise BlockedDestination(f"host '{host}' did not resolve")
        allowed_ip = None
        for ip in addrs:
            if not _ip_blocked(ip):
                allowed_ip = ip
                break
            if ip_scope and in_scope(ip, ip_scope) is not None:
                allowed_ip = ip  # private IP explicitly authorized in scope
                break
        if allowed_ip is None:
            raise BlockedDestination(
                f"host '{host}' resolves only to private/reserved addresses {addrs}")
        return allowed_ip, port

    # ---- request with bounded, re-validated redirects ----------------------

    def request(self, method, url, token):
        orig_host = urlsplit(url).hostname
        history: list[dict] = []
        cur_url = url
        for hop in range(self.max_redirects + 1):
            pinned_ip, _ = self._guard(method, cur_url)       # raises => zero network calls
            same_host = urlsplit(cur_url).hostname == orig_host
            send_creds = bool(token and same_host)
            headers = {"Authorization": f"Bearer {token}"} if send_creds else {}
            self.calls.append((method, cur_url))
            self._pending_pin = pinned_ip
            status, resp_headers, body = self._transport(method, cur_url, headers)
            history.append({"url": cur_url, "pinned_ip": pinned_ip, "status": status,
                            "creds_sent": send_creds, "decision": "allow"})
            location = {k.lower(): v for k, v in (resp_headers or {}).items()}.get("location")
            if status in _REDIRECT_CODES and location:
                cur_url = urljoin(cur_url, location)
                continue
            self.last_meta = {
                "method": method, "final_url": cur_url, "pinned_ip": pinned_ip,
                "redirect_history": history, "authorization_decision": "allow",
                "status": status}
            return status, resp_headers, body
        raise BlockedDestination(f"too many redirects (> {self.max_redirects})")

    # ---- default live transport (pins the validated IP, enforces limits) ---

    def _httpx_transport(self, method, url, headers):
        """Resolver-pinning transport: connect to the exact validated IP while
        preserving the original hostname for TLS SNI and certificate (chain +
        hostname) verification. Because the connect URL uses a literal IP, no
        second DNS resolution happens during connection establishment. A fresh
        client with keep-alive disabled is used per hop, so no pooled connection
        can be reused with a stale pin. TLS verification is NEVER disabled.
        """
        import httpx  # imported lazily; only used against a real authorized target
        from urllib.parse import urlunsplit

        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
        pinned = self._pending_pin or host

        # Build a connect URL whose authority is the PINNED IP (bracket IPv6).
        pin_host = f"[{pinned}]" if (":" in pinned and not pinned.startswith("[")) else pinned
        netloc = f"{pin_host}:{port}" if port else pin_host
        connect_url = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))

        limits = httpx.Limits(max_connections=5, max_keepalive_connections=0)
        send_headers = {**headers, "Host": host} if host else dict(headers)
        with httpx.Client(timeout=self.timeout, follow_redirects=False,
                          limits=limits, verify=self._verify, trust_env=False) as c:
            req = c.build_request(method, connect_url, headers=send_headers)
            # Preserve SNI + cert hostname verification against the ORIGINAL host.
            if parts.scheme == "https" and host:
                req.extensions = {**req.extensions, "sni_hostname": host}
            r = c.send(req, stream=True)
            try:
                chunks, total = [], 0
                for chunk in r.iter_bytes():
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise BlockedDestination(
                            f"response exceeded max_bytes ({self.max_bytes})")
                    chunks.append(chunk)
            finally:
                r.close()
            raw = b"".join(chunks)
            ctype = r.headers.get("content-type", "")
            if "application/json" in ctype:
                import json as _json
                try:
                    body = _json.loads(raw.decode(errors="ignore"))
                except ValueError:
                    body = raw.decode(errors="ignore")
            else:
                body = raw.decode(errors="ignore")
            return r.status_code, dict(r.headers), body


class HttpWriteExecutor:
    """WriteExecutor that performs the (gated) write as a given persona.

    Used ONLY via ControlledWriteService.attempt_write, so the Phase 5 gate runs
    first. Here we only carry out the write the gate already authorized and
    capture the target's response for the demonstration.
    """

    def __init__(self, backend: HttpBackend, persona: Persona, method: str = "PUT"):
        self.backend = backend
        self.persona = persona
        self.method = method

    def perform(self, action, test_resource) -> dict:
        status, headers, body = self.backend.request(self.method, test_resource.identifier,
                                                      self.persona.resolved_token)
        return {
            "request": {"method": self.method, "url": test_resource.identifier,
                        "headers": {"Authorization": f"Bearer {self.persona.resolved_token}"}
                        if self.persona.resolved_token else {},
                        "persona": self.persona.name},
            "response": {"status": status, "headers": headers, "body": body},
            "before": {}, "after": {"status": status},
        }

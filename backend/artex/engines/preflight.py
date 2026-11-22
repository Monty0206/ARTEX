"""Environment preflight check.

Verifies that this deployment has **direct** outbound DNS + HTTPS, which ARTEX's
SSRF-hardened `LiveHttpBackend` requires (it resolves DNS itself, validates/pins
the IP, verifies TLS, and connects directly — it never uses a proxy). The check
exercises the *real* transport path against **neutral control hosts only**, never
the assessment target, and NEVER falls back to a proxy. A real-target assessment
must not start unless preflight reports the environment suitable.
"""
from __future__ import annotations

import datetime as dt
import os
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..authorization import AuthorizationRecord, ScopeEntry
from .accesscontrol.verifier import LiveHttpBackend

# Neutral, widely-available control endpoints. NEVER the assessment target.
DEFAULT_CONTROL_URLS = (
    "https://www.cloudflare.com/",
    "https://example.com/",
    "https://www.wikipedia.org/",
)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _socket_resolver(host: str) -> list[str]:
    return sorted({i[4][0] for i in socket.getaddrinfo(host, 443)})


@dataclass
class PreflightResult:
    suitable: bool
    proxy_detected: bool
    reason: str
    checks: list[dict] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: _now().isoformat())

    def to_dict(self) -> dict:
        return {
            "suitable": self.suitable, "proxy_detected": self.proxy_detected,
            "reason": self.reason, "checks": self.checks,
            "generated_at": self.generated_at,
            "ssrf_controls": "unchanged (resolve->validate->pin, TLS verify, redirect "
                             "re-validation, limits); proxy fallback is never used",
        }


class Preflight:
    def __init__(self, control_urls=None, *, resolver=None, backend=None,
                 target_host: str | None = None, now: dt.datetime | None = None):
        self.control_urls = tuple(control_urls or DEFAULT_CONTROL_URLS)
        self.resolver = resolver or _socket_resolver
        self.backend = backend                 # optional shared backend (tests)
        self.target_host = (target_host or "").lower()
        self.now = now

    def run(self) -> PreflightResult:
        proxy = bool(os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
                     or os.environ.get("https_proxy") or os.environ.get("http_proxy"))
        checks, suitable = [], False
        for url in self.control_urls:
            host = (urlsplit(url).hostname or "").lower()
            # Hard guard: a control host must never be the assessment target.
            if self.target_host and (host == self.target_host
                                     or host.endswith("." + self.target_host)):
                checks.append({"url": url, "host": host, "skipped": True,
                               "detail": "refused: control host overlaps assessment target"})
                continue
            dns_ok, dns_detail = self._dns(host)
            https_ok, https_detail = (False, "skipped (dns failed)")
            if dns_ok:
                https_ok, https_detail = self._https(url, host)
            ok = dns_ok and https_ok
            suitable = suitable or ok
            checks.append({"url": url, "host": host, "dns_ok": dns_ok,
                           "dns_detail": dns_detail, "https_ok": https_ok,
                           "https_detail": https_detail})
        if suitable:
            reason = "Environment suitable: direct DNS + HTTPS confirmed via a control host."
        elif proxy:
            reason = ("Environment UNSUITABLE: a proxy is configured and direct DNS/HTTPS "
                      "failed. ARTEX requires direct outbound egress and does NOT fall back "
                      "to a proxy (doing so would bypass IP pinning). Deploy to a "
                      "direct-egress environment (see docs/DEPLOYMENT.md).")
        else:
            reason = ("Environment UNSUITABLE: direct DNS/HTTPS to control hosts failed. "
                      "Deploy to an environment with direct outbound DNS + HTTPS.")
        return PreflightResult(suitable=suitable, proxy_detected=proxy, reason=reason,
                               checks=checks)

    def _dns(self, host: str):
        try:
            addrs = self.resolver(host)
            return (bool(addrs), f"resolved {addrs[:3]}")
        except Exception as exc:  # noqa: BLE001
            return (False, f"{type(exc).__name__}: {exc}")

    def _https(self, url: str, host: str):
        backend = self.backend or self._default_backend(url, host)
        try:
            status, _h, _b = backend.request("GET", url, None)
            # Any HTTP status means connect + TLS handshake succeeded.
            return (isinstance(status, int) and status > 0, f"HTTP {status}")
        except Exception as exc:  # noqa: BLE001
            return (False, f"{type(exc).__name__}: {exc}")

    def _default_backend(self, url: str, host: str) -> LiveHttpBackend:
        port = urlsplit(url).port or 443
        auth = AuthorizationRecord("preflight", self.now or _now(), "validated",
                                   status="authorized")
        # Scope strictly to the control host; real SSRF-hardened transport, no proxy.
        return LiveHttpBackend(auth, [ScopeEntry("domain", host)],
                               allowed_ports={port}, now=self.now)


def run_preflight(**kwargs) -> PreflightResult:
    return Preflight(**kwargs).run()

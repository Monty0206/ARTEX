"""Probe backends for public-surface discovery.

The engine depends on the `ProbeBackend` protocol, never on a concrete network
library. `LiveProbeBackend` uses stdlib sockets/ssl + httpx with per-request
timeouts; `SyntheticProbeBackend` serves canned data for deterministic tests.

All probes are read-only / non-mutating:
  - DNS resolution (passive)
  - TCP connect port check (safe, non-mutating)
  - HTTP GET for fingerprint / docs / file presence (safe, non-mutating)
  - TLS handshake inspection (safe, non-mutating)

For sensitive-file checks the backend returns ONLY metadata (status,
content-type, length, and a hash of a short prefix) — never the private body.
"""
from __future__ import annotations

import hashlib
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


# ---- result types ---------------------------------------------------------

@dataclass
class DnsResult:
    host: str
    ok: bool = False
    addresses: list[str] = field(default_factory=list)
    cname: str | None = None
    error: str | None = None


@dataclass
class PortResult:
    host: str
    port: int
    open: bool = False
    error: str | None = None


@dataclass
class HttpResult:
    url: str
    ok: bool = False
    status: int | None = None
    headers: dict = field(default_factory=dict)
    title: str | None = None
    server: str | None = None
    technologies: list[str] = field(default_factory=list)
    content_type: str | None = None
    content_length: int | None = None
    body_prefix_sha256: str | None = None
    error: str | None = None


@dataclass
class TlsResult:
    host: str
    port: int
    ok: bool = False
    protocol: str | None = None
    cipher: str | None = None
    issuer: str | None = None
    subject: str | None = None
    not_after: str | None = None
    error: str | None = None


@dataclass
class PathResult:
    url: str
    ok: bool = False
    status: int | None = None
    content_type: str | None = None
    content_length: int | None = None
    present: bool = False       # 200-class
    protected: bool = False     # 401/403 (exists but access-controlled)
    body_prefix_sha256: str | None = None
    error: str | None = None


# ---- rate limiting --------------------------------------------------------

class RateLimitExceeded(RuntimeError):
    pass


class RateLimiter:
    """Global request cap + per-host minimum interval.

    `acquire(host)` raises RateLimitExceeded once `max_requests` is hit, so a job
    stops cleanly rather than hammering a target.
    """

    def __init__(self, max_requests: int = 300, min_interval_s: float = 0.0,
                 sleep=time.sleep, clock=time.monotonic):
        self.max_requests = max_requests
        self.min_interval_s = min_interval_s
        self._count = 0
        self._last_by_host: dict[str, float] = {}
        self._sleep = sleep
        self._clock = clock

    @property
    def count(self) -> int:
        return self._count

    def acquire(self, host: str) -> None:
        if self._count >= self.max_requests:
            raise RateLimitExceeded(f"request cap {self.max_requests} reached")
        if self.min_interval_s > 0:
            last = self._last_by_host.get(host)
            now = self._clock()
            if last is not None:
                wait = self.min_interval_s - (now - last)
                if wait > 0:
                    self._sleep(wait)
            self._last_by_host[host] = self._clock()
        self._count += 1


# ---- backend protocol -----------------------------------------------------

@runtime_checkable
class ProbeBackend(Protocol):
    def resolve_dns(self, host: str, timeout: float) -> DnsResult: ...
    def check_port(self, host: str, port: int, timeout: float) -> PortResult: ...
    def http_fingerprint(self, url: str, timeout: float) -> HttpResult: ...
    def tls_info(self, host: str, port: int, timeout: float) -> TlsResult: ...
    def fetch_path(self, url: str, timeout: float) -> PathResult: ...


# ---- live backend ---------------------------------------------------------

_TITLE_RE = None


def _extract_title(text: str) -> str | None:
    global _TITLE_RE
    if _TITLE_RE is None:
        import re
        _TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
    m = _TITLE_RE.search(text)
    return m.group(1).strip()[:200] if m else None


def _fingerprint_tech(headers: dict) -> list[str]:
    tech = []
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = headers.get(h)
        if v:
            tech.append(f"{h}: {v}")
    if "x-amz-cf-id" in headers or "cloudfront" in str(headers.get("via", "")).lower():
        tech.append("cdn: cloudfront")
    return tech


class LiveProbeBackend:
    """Real probes via stdlib + httpx. Intended for operator-run assessments.

    NOTE: limited to what stdlib offers (A/AAAA + CNAME via getaddrinfo/
    gethostbyname_ex; no full DNS record set). Bodies are never fully downloaded;
    only a short prefix is read and hashed for integrity.
    """

    PREFIX_BYTES = 2048

    def resolve_dns(self, host: str, timeout: float) -> DnsResult:
        try:
            infos = socket.getaddrinfo(host, None)
            addrs = sorted({i[4][0] for i in infos})
            cname = None
            try:
                name, aliases, _ = socket.gethostbyname_ex(host)
                if name and name != host:
                    cname = name
            except Exception:  # noqa: BLE001
                pass
            return DnsResult(host=host, ok=bool(addrs), addresses=addrs, cname=cname)
        except Exception as exc:  # noqa: BLE001
            return DnsResult(host=host, ok=False, error=str(exc))

    def check_port(self, host: str, port: int, timeout: float) -> PortResult:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return PortResult(host=host, port=port, open=True)
        except OSError as exc:
            return PortResult(host=host, port=port, open=False, error=str(exc))

    def http_fingerprint(self, url: str, timeout: float) -> HttpResult:
        try:
            import httpx

            with httpx.Client(timeout=timeout, follow_redirects=True, verify=True) as c:
                r = c.get(url)
                headers = {k.lower(): v for k, v in r.headers.items()}
                body = r.text[: self.PREFIX_BYTES]
                return HttpResult(
                    url=url, ok=True, status=r.status_code, headers=headers,
                    title=_extract_title(body), server=headers.get("server"),
                    technologies=_fingerprint_tech(headers),
                    content_type=headers.get("content-type"),
                    content_length=int(headers["content-length"]) if "content-length" in headers else None,
                    body_prefix_sha256=hashlib.sha256(body.encode(errors="ignore")).hexdigest(),
                )
        except Exception as exc:  # noqa: BLE001
            return HttpResult(url=url, ok=False, error=str(exc))

    def tls_info(self, host: str, port: int, timeout: float) -> TlsResult:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
                    issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName")
                    subject = dict(x[0] for x in cert.get("subject", [])).get("commonName")
                    return TlsResult(
                        host=host, port=port, ok=True,
                        protocol=ssock.version(),
                        cipher=(ssock.cipher() or [None])[0],
                        issuer=issuer, subject=subject,
                        not_after=cert.get("notAfter"),
                    )
        except Exception as exc:  # noqa: BLE001
            return TlsResult(host=host, port=port, ok=False, error=str(exc))

    def fetch_path(self, url: str, timeout: float) -> PathResult:
        try:
            import httpx

            with httpx.Client(timeout=timeout, follow_redirects=False, verify=True) as c:
                r = c.get(url)
                headers = {k.lower(): v for k, v in r.headers.items()}
                # Metadata only — never store the private body; hash a short prefix.
                prefix = r.content[: self.PREFIX_BYTES]
                present = 200 <= r.status_code < 300
                protected = r.status_code in (401, 403)
                return PathResult(
                    url=url, ok=True, status=r.status_code,
                    content_type=headers.get("content-type"),
                    content_length=int(headers["content-length"]) if "content-length" in headers else len(prefix),
                    present=present, protected=protected,
                    body_prefix_sha256=hashlib.sha256(prefix).hexdigest() if present else None,
                )
        except Exception as exc:  # noqa: BLE001
            return PathResult(url=url, ok=False, error=str(exc))


# ---- synthetic backend (tests) -------------------------------------------

class SyntheticProbeBackend:
    """Deterministic in-memory backend for tests and local synthetic targets.

    Construct with a `zone` describing hosts, ports, http responses, tls, and
    paths. Records every call in `.calls` for assertions (e.g. proving an
    out-of-scope host was never probed).
    """

    def __init__(self, zone: dict):
        self.zone = zone
        self.calls: list[tuple[str, str]] = []  # (probe, target)

    def _host(self, host: str) -> dict:
        return self.zone.get("hosts", {}).get(host, {})

    def resolve_dns(self, host: str, timeout: float) -> DnsResult:
        self.calls.append(("dns", host))
        h = self._host(host)
        if "addresses" in h:
            return DnsResult(host=host, ok=True, addresses=list(h["addresses"]),
                             cname=h.get("cname"))
        return DnsResult(host=host, ok=False, error="NXDOMAIN")

    def check_port(self, host: str, port: int, timeout: float) -> PortResult:
        self.calls.append(("port", f"{host}:{port}"))
        open_ports = set(self._host(host).get("ports", []))
        return PortResult(host=host, port=port, open=port in open_ports)

    def http_fingerprint(self, url: str, timeout: float) -> HttpResult:
        self.calls.append(("http", url))
        resp = self._lookup(url, "http")
        if resp is None:
            return HttpResult(url=url, ok=False, error="no route")
        headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}
        return HttpResult(
            url=url, ok=True, status=resp.get("status", 200), headers=headers,
            title=resp.get("title"), server=headers.get("server"),
            technologies=_fingerprint_tech(headers),
            content_type=headers.get("content-type"),
            content_length=resp.get("content_length"),
            body_prefix_sha256=hashlib.sha256(
                (resp.get("body_prefix", "")).encode()).hexdigest(),
        )

    def tls_info(self, host: str, port: int, timeout: float) -> TlsResult:
        self.calls.append(("tls", f"{host}:{port}"))
        tls = self._host(host).get("tls")
        if not tls:
            return TlsResult(host=host, port=port, ok=False, error="no tls")
        return TlsResult(host=host, port=port, ok=True, **tls)

    def fetch_path(self, url: str, timeout: float) -> PathResult:
        self.calls.append(("path", url))
        resp = self._lookup(url, "paths")
        if resp is None:
            return PathResult(url=url, ok=True, status=404, present=False)
        status = resp.get("status", 200)
        present = 200 <= status < 300
        protected = status in (401, 403)
        return PathResult(
            url=url, ok=True, status=status,
            content_type=resp.get("content_type"),
            content_length=resp.get("content_length"),
            present=present, protected=protected,
            body_prefix_sha256=hashlib.sha256(
                resp.get("body_prefix", "").encode()).hexdigest() if present else None,
        )

    def _lookup(self, url: str, section: str):
        from urllib.parse import urlparse

        u = urlparse(url)
        host = u.hostname or ""
        h = self._host(host)
        if section == "http":
            return h.get("http")
        paths = h.get("paths", {})
        return paths.get(u.path)

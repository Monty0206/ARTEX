"""Public Attack-Surface Discovery Engine (Engine A).

Orchestrates DNS → port → HTTP fingerprint → TLS → API-doc → sensitive-file
discovery over an injectable ProbeBackend. Invariants:

  * No probe runs without an explicit allow Decision from `authorize()`.
  * Every decision (allow/deny) is written to the audit log.
  * Passive/safe, non-mutating probes only — no exploitation, auth, or mutation.
  * Rate-limited (global cap + per-host interval) and timeout-bounded.
  * Every finding records evidence, timestamp, source, and confidence.
  * Confirmed public exposure (2xx) vs suspected (401/403) vs unverified are
    distinguished via the Confidence enum.
  * AI (ASRI) output is advisory only and never sets confidence to 'verified'.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import asdict, dataclass, field

from sqlalchemy.orm import Session

from ...audit import record_decision
from ...authorization import (
    Action,
    AuthorizationRecord,
    Intensity,
    ScopeEntry,
    authorize,
    in_scope,
    parse_intensity,
)
from ...models import Asset, Confidence, DiscoveryJob, Evidence, Finding, Severity
from .probes import ProbeBackend, RateLimiter, RateLimitExceeded

DEFAULT_SUBDOMAINS = ["www", "api", "admin", "dev", "staging", "test", "app", "portal"]
DEFAULT_PORTS = [80, 443]
DEFAULT_API_DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs",
    "/swagger-ui/index.html", "/.well-known/openapi.json",
]
DEFAULT_SENSITIVE_PATHS = [
    "/.git/config", "/.env", "/config.json", "/.DS_Store",
    "/backup.zip", "/server-status", "/actuator", "/.well-known/security.txt",
]
WEB_PORTS = {80, 443, 8080, 8443}


@dataclass
class DiscoveryParams:
    subdomains: list[str] = field(default_factory=lambda: list(DEFAULT_SUBDOMAINS))
    ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    api_doc_paths: list[str] = field(default_factory=lambda: list(DEFAULT_API_DOC_PATHS))
    sensitive_paths: list[str] = field(default_factory=lambda: list(DEFAULT_SENSITIVE_PATHS))
    extra_hosts: list[str] = field(default_factory=list)   # re-validated against scope
    max_requests: int = 300
    min_interval_s: float = 0.0
    request_timeout_s: float = 5.0
    intensity_cap: str = "safe"   # engine self-limit; authorization grant also applies
    run_asri: bool = False
    asri_max_findings: int = 5

    def to_dict(self) -> dict:
        return asdict(self)


def _sha(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


class PublicSurfaceDiscoveryEngine:
    name = "public_surface"
    phase = 2

    def __init__(self, backend: ProbeBackend, router=None):
        self.backend = backend
        self.router = router  # ASRI ModelRouter (optional)

    # ---- candidate hosts ----------------------------------------------------

    def candidate_hosts(self, scope: list[ScopeEntry], params: DiscoveryParams) -> list[str]:
        hosts: list[str] = []
        for e in scope:
            if e.kind == "domain":
                hosts.append(e.value)
                hosts.extend(f"{sub}.{e.value}" for sub in params.subdomains)
            elif e.kind == "ip":
                hosts.append(e.value)
            # cidr enumeration intentionally omitted (noisy); documented limitation.
        hosts.extend(params.extra_hosts)
        seen, ordered = set(), []
        for h in hosts:
            if h not in seen:
                seen.add(h)
                ordered.append(h)
        return ordered

    # ---- gate ---------------------------------------------------------------

    def _gate(self, session, job, auth, scope, *, description, target, intensity,
              now, stats) -> bool:
        """Authorize + audit a single probe. Returns True iff allowed.

        Enforces the engine's own intensity cap AND the deterministic grant.
        """
        # Engine self-limit: never attempt above the configured cap.
        if parse_intensity(intensity) > parse_intensity(job.params["intensity_cap"]):
            stats["capped"] += 1
            return False
        action = Action(description=description, target=target, intensity=intensity)
        decision = authorize(action, auth, scope, now=now)
        record_decision(session, decision, assessment_id=job.assessment_id, actor=self.name)
        if decision.allowed:
            stats["allowed"] += 1
        else:
            stats["denied"] += 1
        return decision.allowed

    # ---- persistence helpers ------------------------------------------------

    def _asset(self, session, job, *, kind, value, confidence, scope_ref, attributes=None):
        a = Asset(
            assessment_id=job.assessment_id, job_id=job.id, scope_ref=scope_ref,
            kind=kind, value=value, confidence=Confidence(confidence),
            attributes=attributes or {},
        )
        session.add(a)
        session.flush()
        return a

    def _finding(self, session, job, *, asset, title, description, severity,
                 confidence, scope_ref, evidence):
        f = Finding(
            assessment_id=job.assessment_id, job_id=job.id,
            asset_id=asset.id if asset else None, scope_ref=scope_ref,
            engine=self.name, title=title, description=description,
            severity=Severity(severity), confidence=Confidence(confidence),
        )
        for ev in evidence:
            data = dict(ev.get("data", {}))
            data.setdefault("source", ev.get("source", self.name))
            data.setdefault("observed_at", _now_iso())
            f.evidence.append(
                Evidence(kind=ev["kind"], summary=ev["summary"], data=data, sha256=_sha(data))
            )
        session.add(f)
        session.flush()
        return f

    # ---- main orchestration -------------------------------------------------

    def run_job(
        self,
        session: Session,
        *,
        assessment_id: str,
        auth: AuthorizationRecord | None,
        scope: list[ScopeEntry],
        params: DiscoveryParams | None = None,
        now: dt.datetime | None = None,
    ) -> DiscoveryJob:
        params = params or DiscoveryParams()
        now = now or dt.datetime.now(dt.timezone.utc)
        job = DiscoveryJob(
            assessment_id=assessment_id, engine=self.name, status="running",
            params=params.to_dict(), stats={},
        )
        session.add(job)
        session.commit()

        stats = {
            "probes": 0, "allowed": 0, "denied": 0, "capped": 0,
            "hosts_resolved": 0, "assets": 0, "findings": 0, "asri_runs": 0,
        }
        limiter = RateLimiter(params.max_requests, params.min_interval_s)
        timeout = params.request_timeout_s
        findings_for_asri: list[Finding] = []

        def probe(host: str) -> bool:
            """Reserve a rate-limit slot. Returns True; raises RateLimitExceeded."""
            limiter.acquire(host)
            stats["probes"] += 1
            return True

        try:
            for host in self.candidate_hosts(scope, params):
                entry = in_scope(host, scope)
                scope_ref = entry.value if entry else ""

                # --- DNS (passive) ---
                if not self._gate(session, job, auth, scope,
                                  description="dns_resolve", target=host,
                                  intensity="passive", now=now, stats=stats):
                    continue
                probe(host)
                dns = self.backend.resolve_dns(host, timeout)
                if not dns.ok:
                    continue
                stats["hosts_resolved"] += 1
                host_asset = self._asset(
                    session, job, kind="host", value=host, confidence="reachable",
                    scope_ref=scope_ref,
                    attributes={"addresses": dns.addresses, "cname": dns.cname},
                )
                stats["assets"] += 1
                self._finding(
                    session, job, asset=host_asset,
                    title=f"Resolvable public host: {host}",
                    description="Host resolves in public DNS and maps to authorized scope.",
                    severity="info", confidence="reachable", scope_ref=scope_ref,
                    evidence=[{"kind": "dns", "source": "dns",
                               "summary": f"{host} -> {dns.addresses}",
                               "data": {"host": host, "addresses": dns.addresses,
                                        "cname": dns.cname}}],
                )

                # --- Ports (safe) ---
                open_web_ports = []
                for port in params.ports:
                    if not self._gate(session, job, auth, scope,
                                      description="port_check", target=f"{host}:{port}",
                                      intensity="safe", now=now, stats=stats):
                        continue
                    probe(host)
                    pr = self.backend.check_port(host, port, timeout)
                    if pr.open:
                        host_asset.attributes = {
                            **host_asset.attributes,
                            "open_ports": sorted(set(host_asset.attributes.get("open_ports", []) + [port])),
                        }
                        self._finding(
                            session, job, asset=host_asset,
                            title=f"Open port {port} on {host}",
                            description="TCP port is reachable from the public internet.",
                            severity="info", confidence="exposed", scope_ref=scope_ref,
                            evidence=[{"kind": "port", "source": "tcp_connect",
                                       "summary": f"{host}:{port} open",
                                       "data": {"host": host, "port": port}}],
                        )
                        if port in WEB_PORTS:
                            open_web_ports.append(port)

                # --- HTTP fingerprint + TLS per web port ---
                for port in open_web_ports:
                    scheme = "https" if port in (443, 8443) else "http"
                    base = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}")

                    if self._gate(session, job, auth, scope,
                                  description="http_fingerprint", target=base,
                                  intensity="safe", now=now, stats=stats):
                        probe(host)
                        hr = self.backend.http_fingerprint(base, timeout)
                        if hr.ok and hr.status is not None:
                            self._finding(
                                session, job, asset=host_asset,
                                title=f"Web service fingerprint: {host}",
                                description="Public HTTP response captured (headers/tech/title).",
                                severity="info", confidence="exposed", scope_ref=scope_ref,
                                evidence=[{"kind": "http_fingerprint", "source": "http",
                                           "summary": f"{base} {hr.status} {hr.server or ''}".strip(),
                                           "data": {"url": base, "status": hr.status,
                                                    "server": hr.server, "title": hr.title,
                                                    "technologies": hr.technologies,
                                                    "headers": hr.headers,
                                                    "body_prefix_sha256": hr.body_prefix_sha256}}],
                            )

                    if scheme == "https" and self._gate(
                            session, job, auth, scope, description="tls_inspect",
                            target=f"{host}:{port}", intensity="safe", now=now, stats=stats):
                        probe(host)
                        tr = self.backend.tls_info(host, port, timeout)
                        if tr.ok:
                            weak = tr.protocol in ("TLSv1", "TLSv1.1", "SSLv3")
                            self._finding(
                                session, job, asset=host_asset,
                                title=f"TLS configuration: {host}:{port}",
                                description="TLS handshake metadata captured.",
                                severity="medium" if weak else "info",
                                confidence="exposed", scope_ref=scope_ref,
                                evidence=[{"kind": "tls", "source": "tls",
                                           "summary": f"{tr.protocol} {tr.cipher}",
                                           "data": {"protocol": tr.protocol, "cipher": tr.cipher,
                                                    "issuer": tr.issuer, "subject": tr.subject,
                                                    "not_after": tr.not_after, "weak": weak}}],
                            )

                # --- API documentation + sensitive files (once per host) ---
                if open_web_ports:
                    primary = 443 if 443 in open_web_ports else sorted(open_web_ports)[0]
                    scheme = "https" if primary in (443, 8443) else "http"
                    base = f"{scheme}://{host}" + ("" if primary in (80, 443) else f":{primary}")

                    for path in params.api_doc_paths:
                        url = base + path
                        if not self._gate(session, job, auth, scope,
                                          description="api_doc_probe", target=url,
                                          intensity="safe", now=now, stats=stats):
                            continue
                        probe(host)
                        pres = self.backend.fetch_path(url, timeout)
                        if not pres.ok or pres.status in (None, 404):
                            continue
                        if pres.present:
                            f = self._finding(
                                session, job, asset=host_asset,
                                title=f"Exposed API documentation: {url}",
                                description="Publicly accessible API/OpenAPI documentation (confirmed 2xx).",
                                severity="medium", confidence="exposed", scope_ref=scope_ref,
                                evidence=[{"kind": "api_doc", "source": "http",
                                           "summary": f"{url} {pres.status} {pres.content_type}",
                                           "data": {"url": url, "status": pres.status,
                                                    "content_type": pres.content_type,
                                                    "content_length": pres.content_length}}],
                            )
                            findings_for_asri.append(f)
                        elif pres.protected:
                            self._finding(
                                session, job, asset=host_asset,
                                title=f"Suspected API documentation (access-controlled): {url}",
                                description="Endpoint exists but is access-controlled (401/403).",
                                severity="low", confidence="discovered", scope_ref=scope_ref,
                                evidence=[{"kind": "api_doc", "source": "http",
                                           "summary": f"{url} {pres.status}",
                                           "data": {"url": url, "status": pres.status}}],
                            )

                    # --- Sensitive files (metadata only; never download body) ---
                    for path in params.sensitive_paths:
                        url = base + path
                        if not self._gate(session, job, auth, scope,
                                          description="sensitive_file_probe", target=url,
                                          intensity="safe", now=now, stats=stats):
                            continue
                        probe(host)
                        pres = self.backend.fetch_path(url, timeout)
                        if not pres.ok or pres.status in (None, 404):
                            continue
                        if pres.present:
                            f = self._finding(
                                session, job, asset=host_asset,
                                title=f"Publicly exposed sensitive resource: {url}",
                                description="Sensitive path returns 2xx (metadata only recorded; body not downloaded).",
                                severity="high", confidence="exposed", scope_ref=scope_ref,
                                evidence=[{"kind": "sensitive_file", "source": "http",
                                           "summary": f"{url} {pres.status} {pres.content_type}",
                                           "data": {"url": url, "status": pres.status,
                                                    "content_type": pres.content_type,
                                                    "content_length": pres.content_length,
                                                    "body_prefix_sha256": pres.body_prefix_sha256,
                                                    "note": "metadata only; private body not retrieved"}}],
                            )
                            findings_for_asri.append(f)
                        elif pres.protected:
                            self._finding(
                                session, job, asset=host_asset,
                                title=f"Suspected sensitive resource (access-controlled): {url}",
                                description="Sensitive path exists but is access-controlled (401/403).",
                                severity="low", confidence="discovered", scope_ref=scope_ref,
                                evidence=[{"kind": "sensitive_file", "source": "http",
                                           "summary": f"{url} {pres.status}",
                                           "data": {"url": url, "status": pres.status}}],
                            )

            job.status = "completed"
            job.note = "discovery completed"
        except RateLimitExceeded as exc:
            job.status = "limited"
            job.note = f"rate limit reached: {exc}"

        # Recount persisted rows for accurate stats.
        stats["assets"] = session.query(Asset).filter_by(job_id=job.id).count()
        stats["findings"] = session.query(Finding).filter_by(job_id=job.id).count()

        # --- ASRI advisory analysis (optional, advisory only) ---
        if params.run_asri and self.router is not None:
            from ...ai.asri import compare

            for f in findings_for_asri[: params.asri_max_findings]:
                ev_summaries = [e.summary for e in f.evidence]
                cmp = compare(self.router, f.title, evidence=ev_summaries,
                              assessment_id=assessment_id)
                stats["asri_runs"] += 1
                f.evidence.append(Evidence(
                    kind="asri_analysis",
                    summary=f"ASRI advisory verdict: {cmp.verdict} (advisory only)",
                    data={"verdict": cmp.verdict, "agreement": cmp.agreement,
                          "advisory_confidence": cmp.advisory_confidence,
                          "additional_tests": cmp.additional_tests,
                          "note": cmp.note, "source": "asri"},
                    sha256="",
                ))
                # Advisory only — confidence is NOT elevated to 'verified'.

        job.stats = stats
        job.finished_at = dt.datetime.now(dt.timezone.utc)
        session.add(job)
        session.commit()
        return job

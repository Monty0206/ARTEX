"""Gate-routed HTTP client for black-box discovery.

Every fetch goes through the Phase-6 `LiveHttpBackend`, so it inherits the
deterministic authorization gate, scope enforcement, SSRF defenses (resolve →
validate → pin), redirect re-validation, TLS verification, and response limits.
Read-only (GET/OPTIONS) only. An out-of-scope/blocked destination raises inside
the backend BEFORE any network call; the client records it as `refused` and the
caller skips it — so a denied destination produces zero network calls.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ...evidence.redaction import capture_and_redact, redact_string
from ..accesscontrol.verifier import BlockedDestination, ScopeRefused


@dataclass
class Exchange:
    url: str
    method: str = "GET"
    status: int | None = None
    content_type: str | None = None
    headers: dict = field(default_factory=dict)
    text: str | None = None            # in-memory only; never persisted raw
    json: object | None = None
    refused: bool = False
    refused_reason: str | None = None
    evidence: dict = field(default_factory=dict)   # sanitized/redacted

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300


class BlackBoxClient:
    def __init__(self, backend, token: str | None = None, max_fetches: int = 200):
        self.backend = backend
        self.token = token
        self.max_fetches = max_fetches
        self.fetches = 0
        self.exchanges: list[Exchange] = []

    def fetch(self, url: str, method: str = "GET") -> Exchange:
        ex = Exchange(url=url, method=method)
        if self.fetches >= self.max_fetches:
            ex.refused = True
            ex.refused_reason = "fetch budget exhausted"
            return ex
        try:
            status, headers, body = self.backend.request(method, url, self.token)
        except (ScopeRefused, BlockedDestination) as exc:
            ex.refused = True
            ex.refused_reason = redact_string(str(exc))      # never let a secret leak via a reason
            self.exchanges.append(ex)
            return ex          # zero network calls happened for a refused destination
        except Exception as exc:  # noqa: BLE001 — network/TLS error => inconclusive
            ex.refused = True
            ex.refused_reason = redact_string(f"error: {exc}")
            self.exchanges.append(ex)
            return ex
        self.fetches += 1
        hdr = {k.lower(): v for k, v in (headers or {}).items()}
        ex.status = status
        ex.headers = hdr
        ex.content_type = hdr.get("content-type")
        if isinstance(body, (dict, list)):
            ex.json = body
            ex.text = None
        else:
            ex.text = body if isinstance(body, str) else None
        ex.evidence = capture_and_redact(
            {"method": method, "url": url},
            {"status": status, "headers": hdr,
             "body": body if isinstance(body, (dict, list)) else (ex.text or "")[:2048]})
        self.exchanges.append(ex)
        return ex

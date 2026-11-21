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

from ...authorization import Action, AuthorizationRecord, ScopeEntry, authorize
from ...evidence.redaction import capture_and_redact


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


class LiveHttpBackend:
    """Gate-guarded live HTTP backend for runtime verification against a real,
    explicitly authorized target.

    Before every request it runs the deterministic authorization gate on a
    NON-MUTATING read action (`intensity="validated"`), so the target host must be
    in the active assessment's scope, the authorization must be active/unexpired,
    and the intensity must be granted. If the gate denies, NO network call is
    made (ScopeRefused). Read-only by default; controlled writes continue through
    the Phase 5 ControlledWriteService, never through this backend. Credentials
    are resolved by env-var reference and never stored in reports (redaction also
    strips them). The transport is injectable so tests make no external calls.
    """

    def __init__(self, auth: AuthorizationRecord | None, scope: list[ScopeEntry],
                 *, transport: Callable[[str, str, dict], tuple[int, dict, object]] | None = None,
                 now=None):
        self.auth = auth
        self.scope = scope
        self._transport = transport or self._httpx_transport
        self._now = now
        self.calls: list[tuple[str, str]] = []

    def request(self, method, url, token):
        # Read-only gate check: non-mutating validated action against the URL.
        action = Action(description="ac runtime read-validation", target=url,
                        intensity="validated", mutating=False)
        decision = authorize(action, self.auth, self.scope, now=self._now)
        if not decision.allowed:
            raise ScopeRefused(decision.reason)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.calls.append((method, url))
        return self._transport(method, url, headers)

    @staticmethod
    def _httpx_transport(method, url, headers):
        import httpx  # imported lazily; only used against a real authorized target

        with httpx.Client(timeout=15, follow_redirects=False) as c:
            r = c.request(method, url, headers=headers)
            ctype = r.headers.get("content-type", "")
            body = r.json() if "application/json" in ctype else r.text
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

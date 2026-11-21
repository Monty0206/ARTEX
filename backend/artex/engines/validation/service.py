"""Controlled-write validation service (Phase 5).

The engine-facing seam for authorized validation. It guarantees that **every**
controlled write is independently revalidated by the deterministic authorization
gate before anything happens, then records the decision to the audit log and the
WriteLedger, performs the write only via an injectable executor, and captures
redacted, provenance-stamped evidence.

The service builds the AuthorizationRecord / environment / resource refs from the
DB (operator-authored data). Engines call this service with only an *Action*
(a request) — they cannot supply grants, approvals, or confirmations, so a
proposing engine or AI model can never authorize its own write.
"""
from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...audit import record_decision
from ...authorization import (
    Action,
    AuthorizationRecord,
    ConfirmationRef,
    Decision,
    ScopeEntry,
    TestEnvironmentRef,
    TestResourceRef,
    authorize,
)
from ...evidence.redaction import capture_and_redact
from ...models import (
    Assessment,
    AssessmentStatus,
    Authorization,
    Confidence,
    Evidence,
    Finding,
    Severity,
    TestEnvironment,
    TestResource,
    WriteLedger,
)


class WriteExecutor(Protocol):
    def perform(self, action: Action, test_resource: TestResourceRef) -> dict:
        """Perform the authorized write against the test resource.

        Returns a capture dict: {"request": {...}, "response": {...},
        "before": {...}, "after": {...}}. May contain raw secrets — the service
        redacts before persisting.
        """
        ...


class NoopExecutor:
    """Default executor: performs no real write (no live target configured)."""

    def perform(self, action: Action, test_resource: TestResourceRef) -> dict:
        return {
            "request": {"method": "NOOP", "url": test_resource.identifier,
                        "operation": action.operation},
            "response": {"status": None, "note": "no executor configured; write not performed"},
            "before": {}, "after": {},
        }


@dataclass
class WriteResult:
    decision: Decision
    ledger_id: str
    finding_id: str | None = None
    evidence_id: str | None = None


def _confirmation_ref(raw: dict | None) -> ConfirmationRef | None:
    if not raw:
        return None
    return ConfirmationRef(
        confirmed_by=raw.get("confirmed_by", ""),
        confirmed_at=raw.get("confirmed_at", ""),
        assessment_id=raw.get("assessment_id", ""),
        active=bool(raw.get("active", False)),
        nonce=raw.get("nonce", ""),
    )


class ControlledWriteService:
    def __init__(self, session: Session, executor: WriteExecutor | None = None):
        self.session = session
        self.executor = executor or NoopExecutor()

    # ---- ref builders (from operator-authored DB rows) ----------------------

    def auth_record(self, a: Assessment) -> AuthorizationRecord | None:
        auth = a.authorization
        if auth is None:
            return None
        status = "running" if a.status == AssessmentStatus.running else "authorized"
        return AuthorizationRecord(
            approved_by=auth.approved_by, approved_at=auth.approved_at,
            intensity=auth.intensity, expires_at=auth.expires_at, status=status,
            operator_id=auth.operator_id, assessment_id=a.id,
            allow_controlled_writes=bool(auth.allow_controlled_writes),
            granted_by=auth.granted_by, write_quota=auth.write_quota,
            writes_used=auth.writes_used, test_accounts=tuple(auth.test_accounts or ()),
            cw_confirmation=_confirmation_ref(auth.cw_confirmation),
        )

    def scope(self, a: Assessment) -> list[ScopeEntry]:
        return [ScopeEntry(kind=t.kind.value, value=t.value) for t in a.targets]

    def environments(self, assessment_id: str) -> list[TestEnvironmentRef]:
        rows = self.session.execute(
            select(TestEnvironment).where(TestEnvironment.assessment_id == assessment_id)
        ).scalars().all()
        return [
            TestEnvironmentRef(
                id=e.id, classification=e.classification, isolated=bool(e.isolated),
                approved=bool(e.approved), approved_by=e.approved_by,
                scope_targets=tuple(e.scope_targets or ()), status=e.status,
            ) for e in rows
        ]

    def resources(self, assessment_id: str) -> list[TestResourceRef]:
        rows = self.session.execute(
            select(TestResource).where(TestResource.assessment_id == assessment_id)
        ).scalars().all()
        return [
            TestResourceRef(
                id=r.id, environment_id=r.environment_id, identifier=r.identifier,
                scope_target=r.scope_target, origin=r.origin,
                disposable=bool(r.disposable), status=r.status,
            ) for r in rows
        ]

    # ---- the single entry point for a controlled write ----------------------

    def attempt_write(
        self, *, assessment_id: str, action: Action, engine: str = "validation",
        actor: str = "engine", now: dt.datetime | None = None,
    ) -> WriteResult:
        a = self.session.get(Assessment, assessment_id)
        if a is None:
            raise ValueError("assessment not found")

        auth = self.auth_record(a)
        scope = self.scope(a)
        envs = self.environments(assessment_id)
        resources = self.resources(assessment_id)

        # (1) INDEPENDENT GATE REVALIDATION — every write, no caching.
        decision = authorize(action, auth, scope, resources, envs, now=now)
        record_decision(self.session, decision, assessment_id=assessment_id, actor=actor)

        env = decision.matched_environment
        tr = decision.matched_test_resource
        action_id = uuid.uuid4().hex

        ledger = WriteLedger(
            id=action_id, assessment_id=assessment_id,
            authorization_id=a.authorization.id if a.authorization else None,
            environment_id=env.id if env else None,
            environment_classification=env.classification if env else "",
            test_resource_id=tr.id if tr else None,
            authorization_grant=bool(auth.allow_controlled_writes) if auth else False,
            operator_id=auth.operator_id if auth else "",
            granted_by=auth.granted_by if auth else "",
            env_approved_by=env.approved_by if env else "",
            confirmed_by=(auth.cw_confirmation.confirmed_by if auth and auth.cw_confirmation else ""),
            engine=engine, actor=actor, operation=action.operation,
            decision="allow" if decision.allowed else "deny",
            reason=decision.reason, reversible=bool(action.reversible),
            rollback_status="not_needed",
        )
        self.session.add(ledger)

        result = WriteResult(decision=decision, ledger_id=action_id)

        if not decision.allowed:
            self.session.commit()
            return result

        # (2) Quota accounting on the (operator-granted) authorization.
        a.authorization.writes_used = (a.authorization.writes_used or 0) + 1
        ledger.rollback_status = "pending"

        # (3) Perform the write ONLY via the injectable executor.
        capture = self.executor.perform(action, tr)
        ledger.before_ref = {"present": bool(capture.get("before"))}
        ledger.after_ref = {"present": bool(capture.get("after"))}

        # (4) Capture redacted, provenance-stamped evidence.
        payload = capture_and_redact(capture.get("request", {}), capture.get("response", {}))
        finding = Finding(
            assessment_id=assessment_id, engine=engine,
            title=f"Controlled-write validation: {action.description}",
            description="Authorized controlled write performed against a disposable "
                        "test resource in an approved non-production environment.",
            severity=Severity.info, confidence=Confidence.verified,
            scope_ref=decision.matched_scope.value if decision.matched_scope else "",
        )
        ev = Evidence(
            kind="http_exchange",
            summary=f"redacted controlled-write exchange ({action.operation})",
            data=payload, sha256="",
            redacted=True, original_sha256=payload["original_sha256"],
            provenance={
                "engine": engine, "actor": actor,
                "authorization_id": a.authorization.id,
                "assessment_id": assessment_id, "action_id": action_id,
                "test_resource_id": tr.id, "environment_id": env.id,
                "operator_id": auth.operator_id, "tool": "ControlledWriteService",
                "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            },
        )
        # sha256 over the stored (already redacted) payload for integrity.
        import hashlib
        import json as _json
        ev.sha256 = hashlib.sha256(
            _json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()
        finding.evidence.append(ev)
        self.session.add(finding)
        self.session.flush()
        ledger.rollback_status = "done" if action.reversible else "pending"
        self.session.commit()

        result.finding_id = finding.id
        result.evidence_id = ev.id
        return result

"""Append-only audit logging for authorization decisions and executions."""
from __future__ import annotations

from sqlalchemy.orm import Session

from .authorization import Decision
from .models import AuditEvent


def record_decision(
    session: Session,
    decision: Decision,
    *,
    assessment_id: str | None = None,
    actor: str = "engine",
) -> AuditEvent:
    event = AuditEvent(
        assessment_id=assessment_id,
        actor=actor,
        action=decision.action.description,
        decision="allow" if decision.allowed else "deny",
        detail={
            "target": decision.action.target,
            "intensity": decision.action.intensity,
            "reason": decision.reason,
            "checks": decision.checks,
            "matched_scope": (
                {"kind": decision.matched_scope.kind, "value": decision.matched_scope.value}
                if decision.matched_scope
                else None
            ),
        },
    )
    session.add(event)
    session.commit()
    return event

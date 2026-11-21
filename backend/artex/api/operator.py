"""Operator endpoints (Phase 5). All privileged routes require the authenticated
designated operator; identity is derived server-side and every state change is
audited. Request schemas forbid unknown fields, so a client cannot override
approval/operator fields.
"""
from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..auth.deps import current_account, require_operator
from ..auth.service import COOKIE_NAME, login as svc_login, revoke as svc_revoke
from ..authorization import ScopeEntry, in_scope
from ..config import get_settings
from ..db import get_session
from ..models import (
    Assessment,
    AuditEvent,
    OperatorAccount,
    TestEnvironment,
    TestResource,
)

router = APIRouter(tags=["operator"])


# ---- schemas (extra='forbid' rejects override of approval/operator fields) --

class _Strict(BaseModel):
    model_config = {"extra": "forbid"}


class LoginIn(_Strict):
    username: str
    password: str


class EnvCreateIn(_Strict):
    name: str = Field(min_length=1, max_length=200)
    classification: str = Field(pattern="^(non_production|production|unclassified)$")
    isolated: bool = False
    scope_targets: list[str] = Field(default_factory=list)
    note: str = ""


class ResourceCreateIn(_Strict):
    environment_id: str
    identifier: str = Field(min_length=1, max_length=500)
    scope_target: str
    kind: str = Field(default="record", pattern="^(record|object|account|file)$")
    note: str = ""


class GrantIn(_Strict):
    write_quota: int = Field(ge=0, le=10_000)
    test_accounts: list[str] = Field(default_factory=list)


class ConfirmIn(_Strict):
    nonce: str = ""


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _audit(session: Session, *, operator: OperatorAccount, action: str,
           detail: dict, assessment_id: str | None = None) -> None:
    session.add(AuditEvent(
        assessment_id=assessment_id, actor=f"operator:{operator.username}",
        action=action, decision="allow", detail={**detail, "operator_id": operator.id},
    ))


def _assessment_scope(a: Assessment) -> list[ScopeEntry]:
    return [ScopeEntry(kind=t.kind.value, value=t.value) for t in a.targets]


# ---- authentication -------------------------------------------------------

@router.post("/operator/login")
def login(payload: LoginIn, response: Response, session: Session = Depends(get_session)):
    s = get_settings()
    token = svc_login(session, payload.username, payload.password,
                      ttl_minutes=s.session_ttl_minutes)
    if token is None:
        raise HTTPException(status_code=401, detail="invalid credentials")
    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="strict",
                        max_age=s.session_ttl_minutes * 60)
    return {"token": token, "token_type": "bearer", "expires_in": s.session_ttl_minutes * 60}


@router.post("/operator/logout")
def logout(request: Request, response: Response, session: Session = Depends(get_session),
           acct: OperatorAccount = Depends(current_account)):
    from ..auth.deps import _extract_token

    revoked = svc_revoke(session, _extract_token(request))
    response.delete_cookie(COOKIE_NAME)
    return {"revoked": bool(revoked)}


@router.get("/operator/me")
def me(acct: OperatorAccount = Depends(current_account)):
    return {"operator_id": acct.id, "username": acct.username, "is_operator": bool(acct.is_operator)}


# ---- test environments ----------------------------------------------------

@router.post("/assessments/{assessment_id}/test-environments", status_code=201)
def create_environment(assessment_id: str, payload: EnvCreateIn,
                       session: Session = Depends(get_session),
                       operator: OperatorAccount = Depends(require_operator)):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    # Environment scope_targets must be a subset of the authorized scope.
    scope = _assessment_scope(a)
    for st in payload.scope_targets:
        if in_scope(st, scope) is None:
            raise HTTPException(400, f"scope_target '{st}' is outside the authorized scope")
    env = TestEnvironment(
        assessment_id=a.id, name=payload.name, classification=payload.classification,
        isolated=1 if payload.isolated else 0, approved=0, approved_by="",
        scope_targets=payload.scope_targets, status="active", note=payload.note,
    )
    session.add(env)
    session.flush()
    _audit(session, operator=operator, action="create_test_environment",
           detail={"environment_id": env.id, "classification": env.classification,
                   "isolated": bool(env.isolated)}, assessment_id=a.id)
    session.commit()
    return {"id": env.id, "approved": False, "classification": env.classification}


@router.post("/test-environments/{env_id}/approve")
def approve_environment(env_id: str, session: Session = Depends(get_session),
                        operator: OperatorAccount = Depends(require_operator)):
    env = session.get(TestEnvironment, env_id)
    if env is None:
        raise HTTPException(404, "environment not found")
    env.approved = 1
    env.approved_by = operator.id          # derived server-side, never from client
    env.approved_at = _now()
    _audit(session, operator=operator, action="approve_test_environment",
           detail={"environment_id": env.id, "classification": env.classification},
           assessment_id=env.assessment_id)
    session.commit()
    return {"id": env.id, "approved": True, "approved_by": operator.id}


# ---- test resources (ARTEX-created, disposable) ---------------------------

@router.post("/assessments/{assessment_id}/test-resources", status_code=201)
def register_resource(assessment_id: str, payload: ResourceCreateIn,
                      session: Session = Depends(get_session),
                      operator: OperatorAccount = Depends(require_operator)):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    env = session.get(TestEnvironment, payload.environment_id)
    if env is None or env.assessment_id != a.id:
        raise HTTPException(400, "environment not found for this assessment")
    if in_scope(payload.scope_target, _assessment_scope(a)) is None:
        raise HTTPException(400, "scope_target is outside the authorized scope")
    res = TestResource(
        assessment_id=a.id, environment_id=env.id, kind=payload.kind,
        identifier=payload.identifier, scope_target=payload.scope_target,
        origin="artex_created",            # forced server-side (default policy)
        disposable=1, status="active", attested_by=operator.id, note=payload.note,
    )
    session.add(res)
    session.flush()
    _audit(session, operator=operator, action="register_test_resource",
           detail={"resource_id": res.id, "environment_id": env.id,
                   "origin": "artex_created"}, assessment_id=a.id)
    session.commit()
    return {"id": res.id, "origin": "artex_created", "disposable": True}


# ---- controlled-write grant + confirmation --------------------------------

@router.post("/assessments/{assessment_id}/controlled-writes/grant")
def grant_controlled_writes(assessment_id: str, payload: GrantIn,
                            session: Session = Depends(get_session),
                            operator: OperatorAccount = Depends(require_operator)):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    if a.authorization is None:
        raise HTTPException(409, "assessment is not authorized")
    auth = a.authorization
    auth.operator_id = operator.id         # server-side
    auth.allow_controlled_writes = 1
    auth.granted_by = operator.id          # server-side
    auth.granted_at = _now()
    auth.write_quota = payload.write_quota
    auth.test_accounts = payload.test_accounts
    _audit(session, operator=operator, action="grant_controlled_writes",
           detail={"write_quota": payload.write_quota,
                   "test_accounts": payload.test_accounts}, assessment_id=a.id)
    session.commit()
    return {"assessment_id": a.id, "allow_controlled_writes": True,
            "granted_by": operator.id, "write_quota": payload.write_quota}


@router.post("/assessments/{assessment_id}/controlled-writes/confirm")
def confirm_controlled_writes(assessment_id: str, payload: ConfirmIn,
                              session: Session = Depends(get_session),
                              operator: OperatorAccount = Depends(require_operator)):
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise HTTPException(404, "assessment not found")
    if a.authorization is None:
        raise HTTPException(409, "assessment is not authorized")
    a.authorization.operator_id = operator.id
    a.authorization.cw_confirmation = {
        "confirmed_by": operator.id,        # server-side
        "confirmed_at": _now().isoformat(),
        "assessment_id": a.id,              # bound to THIS assessment
        "active": True,
        "nonce": payload.nonce,
    }
    _audit(session, operator=operator, action="confirm_controlled_writes",
           detail={"assessment_id": a.id}, assessment_id=a.id)
    session.commit()
    return {"assessment_id": a.id, "confirmed_by": operator.id, "active": True}

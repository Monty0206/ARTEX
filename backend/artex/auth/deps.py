"""Auth dependencies — establish operator identity server-side (fail-closed)."""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import OperatorAccount
from .service import COOKIE_NAME, resolve


def _extract_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.cookies.get(COOKIE_NAME)


def current_account(request: Request, session: Session = Depends(get_session)
                    ) -> OperatorAccount:
    """Any authenticated account. 401 if authentication cannot be established."""
    acct = resolve(session, _extract_token(request))
    if acct is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return acct


def require_operator(acct: OperatorAccount = Depends(current_account)) -> OperatorAccount:
    """Authenticated AND the designated operator. 403 for any other identity.

    AI models, ASRI, engines and background workers hold no session token, so
    they cannot satisfy this dependency — privileged operations are unreachable
    to them through the API.
    """
    if not acct.is_operator:
        raise HTTPException(status_code=403, detail="operator privileges required")
    return acct

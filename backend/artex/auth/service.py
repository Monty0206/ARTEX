"""Operator authentication — server-side sessions, PBKDF2 passwords.

Identity is always established server-side: a client presents an opaque session
token (Bearer header or HttpOnly cookie); the server resolves it to a stored
session and its OperatorAccount. `operator_id` is NEVER read from a request body.

No new crypto dependencies: PBKDF2-HMAC-SHA256 (stdlib) for passwords, SHA-256
token hashing (only the hash is stored), `secrets` for token generation.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import OperatorAccount, OperatorSession

_PBKDF2_ITERATIONS = 240_000
COOKIE_NAME = "artex_op_session"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _as_aware(value: dt.datetime) -> dt.datetime:
    # SQLite may return naive datetimes; treat stored times as UTC.
    return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


# ---- passwords ------------------------------------------------------------

def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), _PBKDF2_ITERATIONS)
    return dk.hex(), salt


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, password_hash)


# ---- accounts -------------------------------------------------------------

def get_account_by_username(session: Session, username: str) -> OperatorAccount | None:
    return session.execute(
        select(OperatorAccount).where(OperatorAccount.username == username)
    ).scalar_one_or_none()


def ensure_operator(session: Session, username: str, password: str) -> OperatorAccount:
    """Idempotently create the designated operator account."""
    acct = get_account_by_username(session, username)
    if acct is not None:
        return acct
    ph, salt = hash_password(password)
    acct = OperatorAccount(username=username, password_hash=ph, password_salt=salt,
                           is_operator=1, active=1)
    session.add(acct)
    session.commit()
    return acct


def create_account(session: Session, username: str, password: str,
                   *, is_operator: bool) -> OperatorAccount:
    ph, salt = hash_password(password)
    acct = OperatorAccount(username=username, password_hash=ph, password_salt=salt,
                           is_operator=1 if is_operator else 0, active=1)
    session.add(acct)
    session.commit()
    return acct


# ---- sessions -------------------------------------------------------------

def _token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def login(session: Session, username: str, password: str, *, ttl_minutes: int) -> str | None:
    """Verify credentials and open a server-side session. Returns the raw token,
    or None if authentication fails. The raw token is never stored."""
    acct = get_account_by_username(session, username)
    if acct is None or not acct.active:
        # Still run a hash to reduce timing oracle on username existence.
        hash_password(password)
        return None
    if not verify_password(password, acct.password_hash, acct.password_salt):
        return None
    raw = secrets.token_urlsafe(32)
    sess = OperatorSession(
        token_hash=_token_hash(raw), operator_id=acct.id,
        expires_at=_now() + dt.timedelta(minutes=ttl_minutes),
    )
    session.add(sess)
    session.commit()
    return raw


def resolve(session: Session, raw_token: str | None, *, now: dt.datetime | None = None
            ) -> OperatorAccount | None:
    """Resolve a raw token to its active account. Fail-closed: returns None for
    missing / unknown / expired / revoked sessions or inactive accounts."""
    if not raw_token:
        return None
    now = now or _now()
    sess = session.execute(
        select(OperatorSession).where(OperatorSession.token_hash == _token_hash(raw_token))
    ).scalar_one_or_none()
    if sess is None or sess.revoked or now >= _as_aware(sess.expires_at):
        return None
    acct = session.get(OperatorAccount, sess.operator_id)
    if acct is None or not acct.active:
        return None
    sess.last_used_at = now
    session.commit()
    return acct


def revoke(session: Session, raw_token: str | None) -> bool:
    if not raw_token:
        return False
    sess = session.execute(
        select(OperatorSession).where(OperatorSession.token_hash == _token_hash(raw_token))
    ).scalar_one_or_none()
    if sess is None:
        return False
    sess.revoked = 1
    session.commit()
    return True

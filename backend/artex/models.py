"""SQLAlchemy ORM models — the ARTEX core data model.

Assessment 1—1 Authorization
Assessment 1—N Target (allowlist entries)
Assessment 1—N Asset 1—N Finding 1—N Evidence
ModelCall   — one row per AI invocation (usage/cost/latency)
AuditEvent  — append-only authorization/execution record
"""
from __future__ import annotations

import datetime as dt
import enum
import uuid

from sqlalchemy import (
    JSON,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class AssessmentStatus(str, enum.Enum):
    draft = "draft"
    authorized = "authorized"
    running = "running"
    completed = "completed"
    archived = "archived"


class TargetKind(str, enum.Enum):
    domain = "domain"
    ip = "ip"
    cidr = "cidr"


class Confidence(str, enum.Enum):
    discovered = "discovered"
    reachable = "reachable"
    exposed = "exposed"
    verified = "verified"
    unknown = "unknown"


class Severity(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200))
    status: Mapped[AssessmentStatus] = mapped_column(
        Enum(AssessmentStatus), default=AssessmentStatus.draft
    )
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    authorization: Mapped["Authorization | None"] = relationship(
        back_populates="assessment", uselist=False, cascade="all, delete-orphan"
    )
    targets: Mapped[list["Target"]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    assets: Mapped[list["Asset"]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )


class Authorization(Base):
    __tablename__ = "authorizations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    approved_by: Mapped[str] = mapped_column(String(200))
    approved_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scope_hash: Mapped[str] = mapped_column(String(64))
    # Testing intensity: passive | safe | validated. Never "exploit".
    intensity: Mapped[str] = mapped_column(String(32), default="safe")
    notes: Mapped[str] = mapped_column(Text, default="")

    # --- Phase 5: single-operator controlled-write grant (defaults deny writes) ---
    operator_id: Mapped[str] = mapped_column(String(200), default="")
    allow_controlled_writes: Mapped[bool] = mapped_column(Integer, default=0)
    granted_by: Mapped[str] = mapped_column(String(200), default="")
    granted_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    write_quota: Mapped[int] = mapped_column(Integer, default=0)
    writes_used: Mapped[int] = mapped_column(Integer, default=0)
    test_accounts: Mapped[list] = mapped_column(JSON, default=list)   # credential ref NAMES
    test_resource_scope_hash: Mapped[str] = mapped_column(String(64), default="")
    # Fresh per-assessment confirmation: {confirmed_by, confirmed_at, nonce, active}
    cw_confirmation: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    assessment: Mapped[Assessment] = relationship(back_populates="authorization")


class TestEnvironment(Base):
    __tablename__ = "test_environments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    name: Mapped[str] = mapped_column(String(200), default="")
    classification: Mapped[str] = mapped_column(String(32), default="unclassified")  # non_production|production|unclassified
    isolated: Mapped[bool] = mapped_column(Integer, default=0)
    approved: Mapped[bool] = mapped_column(Integer, default=0)
    approved_by: Mapped[str] = mapped_column(String(200), default="")
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_details: Mapped[dict] = mapped_column(JSON, default=dict)
    scope_targets: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="active")  # active|revoked
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class TestResource(Base):
    __tablename__ = "test_resources"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    environment_id: Mapped[str] = mapped_column(ForeignKey("test_environments.id"))
    kind: Mapped[str] = mapped_column(String(32), default="record")  # record|object|account|file
    identifier: Mapped[str] = mapped_column(String(500))
    scope_target: Mapped[str] = mapped_column(String(300))
    origin: Mapped[str] = mapped_column(String(32), default="artex_created")  # artex_created|operator_declared
    disposable: Mapped[bool] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(32), default="active")  # active|cleaned_up|revoked
    attested_by: Mapped[str] = mapped_column(String(200), default="")
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class WriteLedger(Base):
    __tablename__ = "write_ledger"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)  # == action_id
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    authorization_id: Mapped[str | None] = mapped_column(ForeignKey("authorizations.id"), nullable=True)
    environment_id: Mapped[str | None] = mapped_column(ForeignKey("test_environments.id"), nullable=True)
    environment_classification: Mapped[str] = mapped_column(String(32), default="")
    test_resource_id: Mapped[str | None] = mapped_column(ForeignKey("test_resources.id"), nullable=True)
    authorization_grant: Mapped[bool] = mapped_column(Integer, default=0)
    operator_id: Mapped[str] = mapped_column(String(200), default="")
    granted_by: Mapped[str] = mapped_column(String(200), default="")
    env_approved_by: Mapped[str] = mapped_column(String(200), default="")
    confirmed_by: Mapped[str] = mapped_column(String(200), default="")
    confirmed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    engine: Mapped[str] = mapped_column(String(64), default="")
    actor: Mapped[str] = mapped_column(String(120), default="")
    operation: Mapped[str] = mapped_column(String(32), default="")  # create|update|cleanup
    decision: Mapped[str] = mapped_column(String(16), default="")   # allow|deny
    reason: Mapped[str] = mapped_column(Text, default="")
    reversible: Mapped[bool] = mapped_column(Integer, default=0)
    rollback_status: Mapped[str] = mapped_column(String(16), default="not_needed")
    before_ref: Mapped[dict] = mapped_column(JSON, default=dict)
    after_ref: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    kind: Mapped[TargetKind] = mapped_column(Enum(TargetKind))
    value: Mapped[str] = mapped_column(String(300))

    assessment: Mapped[Assessment] = relationship(back_populates="targets")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    job_id: Mapped[str | None] = mapped_column(ForeignKey("discovery_jobs.id"), nullable=True)
    scope_ref: Mapped[str] = mapped_column(String(300), default="")  # authorized scope it maps to
    kind: Mapped[str] = mapped_column(String(64))  # host, endpoint, api, service...
    value: Mapped[str] = mapped_column(String(500))
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.discovered)

    assessment: Mapped[Assessment] = relationship(back_populates="assets")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    asset_id: Mapped[str | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    job_id: Mapped[str | None] = mapped_column(ForeignKey("discovery_jobs.id"), nullable=True)
    scope_ref: Mapped[str] = mapped_column(String(300), default="")
    engine: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.info)
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.unknown)
    remediation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped[Assessment] = relationship(back_populates="findings")
    asset: Mapped[Asset | None] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"))
    kind: Mapped[str] = mapped_column(String(64))  # http_exchange, log, screenshot, diff...
    summary: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    # --- Phase 5: redaction + provenance ---
    redacted: Mapped[bool] = mapped_column(Integer, default=0)
    original_sha256: Mapped[str] = mapped_column(String(64), default="")
    provenance: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    finding: Mapped[Finding] = relationship(back_populates="evidence")


class ModelCall(Base):
    __tablename__ = "model_calls"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), nullable=True)
    role: Mapped[str] = mapped_column(String(32))  # lead|research|coder|reviewer
    model: Mapped[str] = mapped_column(String(120))
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    ok: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class DiscoveryJob(Base):
    __tablename__ = "discovery_jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"))
    engine: Mapped[str] = mapped_column(String(64), default="public_surface")
    status: Mapped[str] = mapped_column(String(32), default="running")  # running|completed|limited|failed
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    note: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OperatorAccount(Base):
    """A server-side account. Only `is_operator` accounts hold privileged rights.

    Passwords are stored as PBKDF2 hash + per-account salt; never plaintext.
    """
    __tablename__ = "operator_accounts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(200), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    password_salt: Mapped[str] = mapped_column(String(64))
    is_operator: Mapped[bool] = mapped_column(Integer, default=0)
    active: Mapped[bool] = mapped_column(Integer, default=1)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class OperatorSession(Base):
    """Server-side session. The raw token is returned to the client once; only
    its SHA-256 hash is stored, so a DB leak does not expose live tokens."""
    __tablename__ = "operator_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    operator_id: Mapped[str] = mapped_column(ForeignKey("operator_accounts.id"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Integer, default=0)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), nullable=True)
    actor: Mapped[str] = mapped_column(String(120), default="system")
    action: Mapped[str] = mapped_column(String(120))
    decision: Mapped[str] = mapped_column(String(32))  # allow|deny
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

"""Pydantic request/response schemas."""
from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, Field


class TargetIn(BaseModel):
    kind: str = Field(pattern="^(domain|ip|cidr)$")
    value: str


class AuthorizationIn(BaseModel):
    approved_by: str
    intensity: str = Field(default="safe", pattern="^(passive|safe|validated)$")
    expires_at: dt.datetime | None = None
    notes: str = ""


class AssessmentCreate(BaseModel):
    name: str
    targets: list[TargetIn] = Field(default_factory=list)


class AssessmentOut(BaseModel):
    id: str
    name: str
    status: str
    created_at: dt.datetime
    targets: list[TargetIn] = Field(default_factory=list)
    authorized: bool = False

    model_config = {"from_attributes": True}


class ScopeCheckIn(BaseModel):
    target: str
    intensity: str = "safe"
    mutating: bool = False


class ScopeCheckOut(BaseModel):
    allowed: bool
    reason: str
    checks: dict
    matched_scope: dict | None = None


class DiscoveryStartIn(BaseModel):
    subdomains: list[str] | None = None
    ports: list[int] | None = None
    api_doc_paths: list[str] | None = None
    sensitive_paths: list[str] | None = None
    extra_hosts: list[str] = Field(default_factory=list)
    max_requests: int = 300
    min_interval_s: float = 0.0
    request_timeout_s: float = 5.0
    intensity_cap: str = Field(default="safe", pattern="^(passive|safe)$")
    run_asri: bool = False
    asri_max_findings: int = 5


class JobOut(BaseModel):
    id: str
    assessment_id: str
    engine: str
    status: str
    params: dict
    stats: dict
    note: str
    started_at: dt.datetime
    finished_at: dt.datetime | None = None

    model_config = {"from_attributes": True}


class EvidenceOut(BaseModel):
    id: str
    kind: str
    summary: str
    data: dict
    sha256: str
    created_at: dt.datetime

    model_config = {"from_attributes": True}


class AssetOut(BaseModel):
    id: str
    kind: str
    value: str
    scope_ref: str
    confidence: str
    attributes: dict

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: str
    engine: str
    title: str
    description: str
    severity: str
    confidence: str
    scope_ref: str
    asset_id: str | None = None
    evidence: list[EvidenceOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class CompareIn(BaseModel):
    hypothesis: str
    evidence: list[str] = Field(default_factory=list)
    assessment_id: str | None = None


class RoleOpinionOut(BaseModel):
    role: str
    model: str
    asserts_vulnerability: bool
    confidence: float
    assumptions: list[str]
    recommended_tests: list[str]
    evidence_cited: list[str]
    fell_back: bool


class CompareOut(BaseModel):
    hypothesis: str
    agreement: bool
    assertion_split: dict
    unsupported_assumptions: list[str]
    missing_evidence: bool
    additional_tests: list[str]
    advisory_confidence: float
    verdict: str
    note: str
    opinions: list[RoleOpinionOut]

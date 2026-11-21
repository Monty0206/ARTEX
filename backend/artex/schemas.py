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

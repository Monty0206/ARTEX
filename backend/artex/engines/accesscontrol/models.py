"""Data types for Phase 6 access-control analysis."""
from __future__ import annotations

from dataclasses import dataclass, field

# Access-control finding classes (kept distinct from the generic Confidence enum).
#   source_weakness   — confirmed missing/ineffective control in source code
#   runtime_confirmed — a controlled runtime test actually obtained unauthorized access
#   potential         — a plausible exposure that requires runtime validation
#   protected         — the endpoint has effective controls (reported, not a vuln)
AC_CLASSES = ("source_weakness", "runtime_confirmed", "potential", "protected")

# Weakness categories (OWASP API-aligned).
WEAKNESS = (
    "missing_authentication",
    "auth_bypass_indicator",
    "bfla",                      # broken function-level authz (e.g. user -> admin)
    "bola",                      # broken object-level authz (IDOR)
    "privilege_escalation",
    "mass_assignment",
    "excessive_data_exposure",
    "insecure_internal_api",
    "unprotected_admin",
    "unauthorized_write",
)


@dataclass
class RouteModel:
    path: str
    method: str
    file: str
    line: int                       # decorator line
    handler_name: str
    handler_line: int
    framework: str = "unknown"      # fastapi | flask | express | gin | chi | nethttp | ...
    language: str = "unknown"       # python | javascript | typescript | go | java | php
    analysis_depth: str = "ast"     # ast | structural (how the route was parsed)
    auth_detectable: bool = True    # False if the parser cannot reliably resolve auth/middleware
    auth_deps: list[str] = field(default_factory=list)
    authz_role_deps: list[str] = field(default_factory=list)
    has_403: bool = False
    role_check: bool = False
    ownership_check: bool = False
    path_params: list[str] = field(default_factory=list)
    fetches_by_id: bool = False
    mass_assignment: bool = False
    response_model: str | None = None
    sensitive_return: bool = False
    is_admin_route: bool = False
    is_internal_route: bool = False

    @property
    def writes(self) -> bool:
        return self.method in ("POST", "PUT", "PATCH", "DELETE")

    @property
    def authenticated(self) -> bool:
        return bool(self.auth_deps)


@dataclass
class PathNode:
    kind: str          # public_entry|route|auth_middleware|authz_check|controller|service|db_query|data
    label: str
    present: bool = True
    file: str | None = None
    line: int | None = None
    evidenced: bool = True   # True = backed by source (file:line/observed); False = inferred


@dataclass
class ExposurePath:
    endpoint: str
    method: str
    nodes: list[PathNode] = field(default_factory=list)
    break_point: str | None = None     # kind of the first missing/ineffective control
    explanation: str = ""


@dataclass
class ACFinding:
    weakness: str
    endpoint: str
    method: str
    file: str
    line: int
    ac_class: str                      # one of AC_CLASSES
    severity: str
    required_privilege: str
    actual_behaviour: str
    auth_missing: bool
    authz_insufficient: bool
    exposed: str                       # data/functionality exposed
    source_evidence: list[dict] = field(default_factory=list)   # [{file,line,snippet}]
    runtime_evidence: dict | None = None
    exposure_path: dict | None = None
    remediation: str = ""
    regression_test: str = ""
    inference_note: str = ""

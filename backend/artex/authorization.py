"""Deterministic authorization & scope enforcement — the ARTEX safety core.

This module is the ONLY place that decides whether an action against a target is
permitted. No AI model output passes through here; inputs are concrete action
descriptors. Every decision is auditable and side-effect free (pure functions),
so it can be unit-tested exhaustively.

Rules enforced:
  1. The assessment must carry a valid Authorization (present, not expired,
     status authorized/running).
  2. The action's target must match the target allowlist:
       - domain targets match the exact host and its subdomains
       - ip targets match that exact address
       - cidr targets match any address inside the network
  3. The action's intensity must not exceed the authorized intensity.
     Ordering: passive < safe < validated. "exploit"/destructive is never valid.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
from dataclasses import dataclass, field
from enum import IntEnum
from urllib.parse import urlparse


class Intensity(IntEnum):
    passive = 0   # observe only (e.g. read authorized source, DNS lookups)
    safe = 1      # non-mutating requests within scope
    validated = 2 # controlled validation with authorized test accounts/synthetic data


# Intensities that are never authorized regardless of record contents.
FORBIDDEN_INTENSITIES = {"exploit", "destructive", "persistence", "exfiltration"}


def parse_intensity(value: str) -> Intensity:
    key = (value or "").strip().lower()
    if key in FORBIDDEN_INTENSITIES:
        raise ValueError(f"intensity '{value}' is never authorized")
    try:
        return Intensity[key]
    except KeyError as exc:
        raise ValueError(f"unknown intensity '{value}'") from exc


@dataclass(frozen=True)
class ScopeEntry:
    kind: str   # "domain" | "ip" | "cidr"
    value: str


# Operations that are destructive and never permitted via the validated path.
DESTRUCTIVE_OPS = {"delete", "drop", "truncate", "destroy", "purge", "wipe"}


@dataclass(frozen=True)
class ConfirmationRef:
    """Fresh, per-assessment controlled-write confirmation issued by the operator."""
    confirmed_by: str
    confirmed_at: dt.datetime
    assessment_id: str
    active: bool = True
    nonce: str = ""


@dataclass(frozen=True)
class TestEnvironmentRef:
    """An approved, classified test environment (operator-authored)."""
    __test__ = False  # not a pytest test class
    id: str
    classification: str           # non_production | production | unclassified
    isolated: bool
    approved: bool
    approved_by: str
    scope_targets: tuple[str, ...]
    status: str = "active"        # active | revoked


@dataclass(frozen=True)
class TestResourceRef:
    """A registered disposable test resource (operator/ARTEX-authored)."""
    __test__ = False  # not a pytest test class
    id: str
    environment_id: str
    identifier: str
    scope_target: str
    origin: str                   # artex_created | operator_declared
    disposable: bool
    status: str = "active"        # active | cleaned_up | revoked


@dataclass(frozen=True)
class AuthorizationRecord:
    approved_by: str
    approved_at: dt.datetime
    intensity: str
    expires_at: dt.datetime | None = None
    status: str = "authorized"  # authorized | running (others => invalid)
    # --- Phase 5: controlled-write grant (single-operator model). Defaults keep
    #     every existing construction behaving exactly as before (writes denied). ---
    operator_id: str = ""                       # the single authorized operator account
    assessment_id: str = ""                     # assessment this authorization belongs to
    allow_controlled_writes: bool = False       # operator grant; default denies writes
    granted_by: str = ""                        # must equal operator_id
    write_quota: int = 0
    writes_used: int = 0
    test_accounts: tuple[str, ...] = ()         # credential reference NAMES, never secrets
    cw_confirmation: ConfirmationRef | None = None  # fresh per-assessment confirmation


@dataclass(frozen=True)
class Action:
    """A concrete, already-resolved action an engine wants to perform.

    An engine/AI only ever authors an Action (a *request*). It carries no
    authority: all grants/approvals/confirmations live on the operator-authored
    AuthorizationRecord / TestEnvironmentRef / TestResourceRef, so a proposing
    engine can never grant itself a controlled write.
    """
    description: str
    target: str            # host, ip, or URL
    intensity: str = "safe"
    mutating: bool = False  # True => would change target state (controlled-write path)
    # --- Phase 5 controlled-write request fields (defaults = a read action) ---
    test_resource_id: str | None = None
    operation: str = "read"            # read | create | update | cleanup
    write_batch_size: int = 1          # > 1 => bulk => denied
    credential_ref: str | None = None  # name of the test credential used
    reversible: bool = False           # engine's claim; gate still requires True for writes


@dataclass
class Decision:
    allowed: bool
    reason: str
    action: Action
    matched_scope: ScopeEntry | None = None
    matched_test_resource: TestResourceRef | None = None
    matched_environment: TestEnvironmentRef | None = None
    checks: dict = field(default_factory=dict)


def _host_of(target: str) -> str:
    """Extract a bare host/ip from a URL or host string."""
    t = target.strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    # strip any path/port if present on a bare host
    t = t.split("/")[0]
    if t.count(":") == 1 and not _is_ip(t):  # host:port (not an IPv6 literal)
        t = t.split(":")[0]
    return t.lower()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _domain_matches(host: str, domain: str) -> bool:
    host = host.lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def _ip_matches(host: str, entry: ScopeEntry) -> bool:
    if not _is_ip(host):
        return False
    addr = ipaddress.ip_address(host)
    if entry.kind == "ip":
        return _is_ip(entry.value) and addr == ipaddress.ip_address(entry.value)
    if entry.kind == "cidr":
        try:
            return addr in ipaddress.ip_network(entry.value, strict=False)
        except ValueError:
            return False
    return False


def scope_hash(entries: list[ScopeEntry]) -> str:
    canonical = "\n".join(sorted(f"{e.kind}:{e.value.lower().strip()}" for e in entries))
    return hashlib.sha256(canonical.encode()).hexdigest()


def in_scope(target: str, scope: list[ScopeEntry]) -> ScopeEntry | None:
    """Return the matching scope entry, or None. Deterministic, side-effect free."""
    host = _host_of(target)
    if not host:
        return None
    for entry in scope:
        if entry.kind == "domain" and _domain_matches(host, entry.value):
            return entry
        if entry.kind in ("ip", "cidr") and _ip_matches(host, entry):
            return entry
    return None


def _infer_scope_entry(value: str) -> ScopeEntry:
    """Infer a ScopeEntry kind from a raw environment scope-target string."""
    v = value.strip()
    if "/" in v:
        return ScopeEntry("cidr", v)
    if _is_ip(v):
        return ScopeEntry("ip", v)
    return ScopeEntry("domain", v)


def map_target_to_environment(
    target: str, environments: tuple[TestEnvironmentRef, ...] | list[TestEnvironmentRef]
) -> TestEnvironmentRef | None:
    """Return the single ACTIVE environment whose scope_targets claim the target.

    Returns None if zero environments match OR if more than one match (ambiguous
    ⇒ fail closed). Classification/approval/isolation are checked by the gate, not
    here — a production environment still "maps" and is then denied as read-only.
    """
    matches = []
    for env in environments:
        if env.status != "active":
            continue
        entries = [_infer_scope_entry(s) for s in env.scope_targets]
        if in_scope(target, entries) is not None:
            matches.append(env)
    return matches[0] if len(matches) == 1 else None


def authorize(
    action: Action,
    auth: AuthorizationRecord | None,
    scope: list[ScopeEntry],
    test_resources: tuple[TestResourceRef, ...] | list[TestResourceRef] = (),
    test_environments: tuple[TestEnvironmentRef, ...] | list[TestEnvironmentRef] = (),
    now: dt.datetime | None = None,
) -> Decision:
    """Master gate. Returns an allow/deny Decision with a reason and checks map.

    Deny-by-default: any failed check results in deny. Non-mutating actions take
    the exact same path as Phase 1/2 (steps A–E). Mutating actions take the
    additive controlled-write path (step F) — every reason there contains the
    word "mutating".
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    checks: dict = {}

    # (A) Intensity must be a known, non-forbidden value.
    try:
        requested = parse_intensity(action.intensity)
    except ValueError as exc:
        return Decision(False, str(exc), action, checks={"intensity_valid": False})
    checks["intensity_valid"] = True

    # (B) Authorization record must exist and be valid.
    if auth is None:
        return Decision(False, "no authorization record", action, checks={**checks, "authorized": False})
    if auth.status not in ("authorized", "running"):
        return Decision(False, f"authorization status '{auth.status}' is not active", action,
                        checks={**checks, "authorized": False})
    if auth.expires_at is not None and now >= auth.expires_at:
        return Decision(False, "authorization has expired", action,
                        checks={**checks, "authorized": False, "not_expired": False})
    checks["authorized"] = True
    checks["not_expired"] = True

    # (C) Requested intensity must not exceed authorized intensity.
    try:
        granted = parse_intensity(auth.intensity)
    except ValueError as exc:
        return Decision(False, f"authorization intensity invalid: {exc}", action,
                        checks={**checks, "intensity_within_grant": False})
    if requested > granted:
        return Decision(
            False,
            f"requested intensity '{action.intensity}' exceeds authorized '{auth.intensity}'",
            action,
            checks={**checks, "intensity_within_grant": False},
        )
    checks["intensity_within_grant"] = True

    # (D) Target must be in the allowlist.
    matched = in_scope(action.target, scope)
    if matched is None:
        return Decision(False, f"target '{action.target}' is not in the authorized scope", action,
                        checks={**checks, "in_scope": False})
    checks["in_scope"] = True

    # (E) NON-MUTATING -> ALLOW. Identical to Phase 1/2 behaviour.
    if not action.mutating:
        checks["non_mutating"] = True
        return Decision(True, "authorized", action, matched_scope=matched, checks=checks)

    # (F) CONTROLLED-WRITE PATH (additive, deny-by-default).
    #     Every reason below contains "mutating" so existing tests stay green.
    def deny(reason: str, **extra) -> Decision:
        return Decision(False, reason, action, matched_scope=matched,
                        checks={**checks, **extra})

    if requested != Intensity.validated:
        return deny("mutating action requires 'validated' intensity",
                    intensity_is_validated=False)
    checks["intensity_is_validated"] = True

    if not auth.allow_controlled_writes:
        return deny("mutating action requires controlled-write authorization",
                    controlled_write_granted=False)
    checks["controlled_write_granted"] = True

    # Grant must be attributed to the single authorized operator.
    if not auth.operator_id or auth.granted_by != auth.operator_id:
        return deny("mutating action: controlled-write grant not by the authorized operator",
                    grant_by_operator=False)
    checks["grant_by_operator"] = True

    # (F.0) Fresh per-assessment operator confirmation (before the first write).
    c = auth.cw_confirmation
    if (c is None or not c.active or c.confirmed_by != auth.operator_id
            or c.assessment_id != auth.assessment_id):
        return deny("mutating action requires fresh operator confirmation for this assessment",
                    operator_confirmation_fresh=False)
    checks["operator_confirmation_fresh"] = True

    # (F.1) Environment gate (re-verified on every write; fail closed).
    env = map_target_to_environment(action.target, test_environments)
    if env is None or env.status != "active":
        return deny("mutating action: target maps to no approved test environment",
                    environment_mapped=False)
    if env.classification == "production":
        return deny("mutating action: production environment is read-only",
                    environment_non_production=False)
    if env.classification != "non_production":
        return deny("mutating action: environment could not be reliably classified",
                    environment_non_production=False)
    checks["environment_non_production"] = True
    if not env.isolated:
        return deny("mutating action: environment is not attested isolated",
                    environment_isolated=False)
    checks["environment_isolated"] = True
    if not env.approved or env.approved_by != auth.operator_id:
        return deny("mutating action: environment not approved by the authorized operator",
                    environment_approved_by_operator=False)
    checks["environment_approved_by_operator"] = True

    # (F.2) Safety classifier.
    if action.operation in DESTRUCTIVE_OPS:
        return deny("mutating action uses a destructive operation", reversible_ok=False)
    if action.write_batch_size > 1:
        return deny("mutating action is bulk (batch > 1)", not_bulk=False)
    checks["not_bulk"] = True
    if auth.writes_used >= auth.write_quota:
        return deny("mutating action exceeds write quota", within_quota=False)
    checks["within_quota"] = True
    if not action.reversible:
        return deny("mutating action is not reversible", reversible_ok=False)
    checks["reversible_ok"] = True

    # (F.3) Test resource: ARTEX-created, disposable, in THIS environment, in scope.
    tr = next((r for r in test_resources if r.id == action.test_resource_id), None)
    if tr is None or not tr.disposable or tr.status != "active":
        return deny("mutating action lacks a valid disposable test resource",
                    test_resource_valid=False)
    if tr.origin != "artex_created":
        return deny("mutating action: test resource is not ARTEX-created",
                    resource_artex_created=False)
    checks["resource_artex_created"] = True
    if tr.environment_id != env.id:
        return deny("mutating action: test resource not in the approved environment",
                    resource_in_environment=False)
    checks["resource_in_environment"] = True
    if in_scope(tr.scope_target, scope) is None:
        return deny("mutating action: test resource not in target scope",
                    test_resource_in_scope=False)
    checks["test_resource_in_scope"] = True

    # (F.4) Credential isolation.
    if action.credential_ref not in auth.test_accounts:
        return deny("mutating action: credential not in authorized test accounts",
                    credential_isolated=False)
    checks["credential_isolated"] = True

    return Decision(True, "authorized controlled write", action, matched_scope=matched,
                    matched_test_resource=tr, matched_environment=env, checks=checks)

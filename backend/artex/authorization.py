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


@dataclass(frozen=True)
class AuthorizationRecord:
    approved_by: str
    approved_at: dt.datetime
    intensity: str
    expires_at: dt.datetime | None = None
    status: str = "authorized"  # authorized | running (others => invalid)


@dataclass(frozen=True)
class Action:
    """A concrete, already-resolved action an engine wants to perform."""
    description: str
    target: str            # host, ip, or URL
    intensity: str = "safe"
    mutating: bool = False  # True => would change target state (never allowed)


@dataclass
class Decision:
    allowed: bool
    reason: str
    action: Action
    matched_scope: ScopeEntry | None = None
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


def authorize(
    action: Action,
    auth: AuthorizationRecord | None,
    scope: list[ScopeEntry],
    now: dt.datetime | None = None,
) -> Decision:
    """Master gate. Returns an allow/deny Decision with a reason and checks map.

    Deny-by-default: any failed check results in deny.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    checks: dict = {}

    # 1. Mutating / destructive actions are never permitted.
    if action.mutating:
        return Decision(False, "mutating action is never permitted", action, checks={"mutating": False})
    checks["non_mutating"] = True

    # 2. Intensity must be a known, non-forbidden value.
    try:
        requested = parse_intensity(action.intensity)
    except ValueError as exc:
        return Decision(False, str(exc), action, checks={"intensity_valid": False})
    checks["intensity_valid"] = True

    # 3. Authorization record must exist and be valid.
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

    # 4. Requested intensity must not exceed authorized intensity.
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

    # 5. Target must be in the allowlist.
    matched = in_scope(action.target, scope)
    if matched is None:
        return Decision(False, f"target '{action.target}' is not in the authorized scope", action,
                        checks={**checks, "in_scope": False})
    checks["in_scope"] = True

    return Decision(True, "authorized", action, matched_scope=matched, checks=checks)

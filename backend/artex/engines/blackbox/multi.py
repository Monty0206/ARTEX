"""Multi-persona black-box discovery (authenticated + anonymous), with session
isolation and cross-persona comparison.

Each persona gets its OWN gate-routed client and only ever sends its own token, so
sessions and evidence are isolated. Tokens are resolved from secure references and
redacted from evidence. Comparison surfaces POTENTIAL access-control weaknesses;
nothing is confirmed here (that is the Phase 6 operator-approved workflow).
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from .client import BlackBoxClient
from .compare import compare_personas
from .engine import BlackBoxDiscoveryEngine


@dataclass
class MultiPersonaResult:
    base_url: str
    origin: str
    per_persona: dict = field(default_factory=dict)   # name -> {authenticated, role, result, client}
    comparison: dict = field(default_factory=dict)


def discover_personas(backend, base_url: str, personas, *, origin: str = "fixture",
                      max_pages: int = 25, max_fetches: int = 300,
                      scope=None) -> MultiPersonaResult:
    engine = BlackBoxDiscoveryEngine()
    scope = scope if scope is not None else getattr(backend, "scope", None)
    per: dict = {}
    for p in personas:
        client = BlackBoxClient(backend, token=p.token, max_fetches=max_fetches)
        res = engine.run(client, base_url, origin=origin, max_pages=max_pages, scope=scope)
        per[p.name] = {"authenticated": p.authenticated, "role": p.role,
                       "result": res, "client": client}
    comparison = compare_personas(per)
    return MultiPersonaResult(base_url=base_url, origin=origin,
                              per_persona=per, comparison=comparison)


def _2xx(s) -> bool:
    return isinstance(s, int) and 200 <= s < 300


def _credential_status(entry, anon_status: dict) -> str:
    """Distinguish genuine anonymous access from credentials that do not work.

    - no_credentials: persona carries no token (true anonymous).
    - effective: token present AND it unlocked at least one endpoint that
      anonymous was denied (401/403) → the session is working.
    - ineffective: token present but it never unlocked anything anonymous was
      denied → likely expired/invalid credentials (NOT genuine anonymous access).
    """
    if not entry["authenticated"]:
        return "no_credentials"
    for e in entry["result"].endpoints:
        if e.provenance == "directly_observed" and _2xx(e.status) \
                and anon_status.get(e.path) in (401, 403):
            return "effective"
    return "ineffective"


def _persona_summary(entry, anon_status: dict) -> dict:
    res = entry["result"]
    eps = res.endpoints
    return {
        "authenticated": entry["authenticated"], "role": entry["role"],
        "credential_status": _credential_status(entry, anon_status),
        "pages": len(res.pages), "bundles": len(res.bundles),
        "endpoints_observed": sum(1 for e in eps if e.provenance == "directly_observed"),
        "endpoints_public": sum(1 for e in eps if e.auth_observed == "public"),
        "endpoints_protected": sum(1 for e in eps if e.auth_observed == "protected"),
    }


def build_multi_report(mpr: MultiPersonaResult) -> dict:
    sig_by_type: dict = {}
    for s in mpr.comparison.get("signals", []):
        sig_by_type.setdefault(s["type"], 0)
        sig_by_type[s["type"]] += 1

    # anonymous endpoint statuses, used to grade each persona's credentials
    anon_entry = mpr.per_persona.get("anonymous")
    anon_status = {e.path: e.status for e in anon_entry["result"].endpoints} if anon_entry else {}
    personas = {name: _persona_summary(entry, anon_status)
                for name, entry in mpr.per_persona.items()}

    # union of directly-observed endpoints across personas
    observed, inferred, protected = set(), set(), set()
    for entry in mpr.per_persona.values():
        for e in entry["result"].endpoints:
            (observed if e.provenance == "directly_observed" else inferred).add(e.path)
            if e.auth_observed == "protected":
                protected.add(e.path)

    # Discovered-host inventory (persona-independent; use the anonymous crawl).
    dh = anon_entry["result"].discovered_hosts if anon_entry else []
    discovered_hosts = [
        {"host": d.host, "relationship": d.relationship, "category": d.category,
         "in_scope": d.in_scope, "contacted": d.contacted, "confirmed": d.confirmed,
         "requires_authorization": d.requires_authorization,
         "reference_count": d.reference_count, "sample_urls": d.sample_urls} for d in dh]

    ineffective = [n for n, p in personas.items() if p["credential_status"] == "ineffective"]
    warnings = []
    if ineffective:
        warnings.append(
            f"Personas with configured credentials that did not unlock any endpoint "
            f"denied to anonymous: {ineffective}. Their credentials may be expired/"
            f"invalid; their results reflect limited (possibly anonymous-equivalent) "
            f"access and must not be read as 'no access boundary'.")

    return {
        "base_url": mpr.base_url,
        "origin": mpr.origin,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "personas": personas,
        "credential_warnings": warnings,
        "discovered_hosts": discovered_hosts,
        "hosts_requiring_authorization": [d["host"] for d in discovered_hosts
                                          if d["requires_authorization"]],
        "before_after_authentication": mpr.comparison.get("before_after", {}),
        "endpoint_comparison": mpr.comparison.get("endpoints", []),
        "potential_access_control_signals": {   # kept for compatibility
            "by_type": sig_by_type, "signals": mpr.comparison.get("signals", [])},
        # Explicit evidence/classification separation (requirement 4).
        "classification": {
            "direct_observations": sorted(observed),
            "runtime_observations": mpr.comparison.get("signals", []),
            "inferences": sorted(inferred - observed),
            "potential_security_weaknesses": {
                "by_type": sig_by_type, "signals": mpr.comparison.get("signals", [])},
            "runtime_confirmed_vulnerabilities": [],   # ALWAYS empty here — black-box never confirms
            "protected_behaviour": sorted(protected),
            "unknown_or_untested": {
                "templated_or_inferred_endpoints": sorted(inferred - observed),
                "notes": [
                    "Object-scoped (templated) endpoints are not fetched without an "
                    "authorized test id, so their access control is untested here.",
                    "Cookie-based sessions are not carried (only bearer tokens are sent); "
                    "cookie-authenticated surface is untested.",
                    "Endpoints behind flows not reachable by crawling are unknown.",
                ]},
        },
        "runtime_confirmed_vulnerabilities": {
            "count": 0,
            "note": "Black-box discovery never confirms a vulnerability. Confirmation "
                    "requires the Phase 6 operator-approved runtime validation workflow "
                    "with correlated evidence and authorized test resources.",
        },
        "provenance_legend": {
            "directly_observed": "ARTEX fetched the endpoint and saw the response",
            "runtime_observation": "a cross-persona behavioural difference was observed",
            "inferred": "derived from a JS string / doc, not fetched",
            "source_confirmed": "confirmed from authorized source (not used in black-box)",
            "unknown": "no evidence",
        },
        "notice": (
            "Multi-persona black-box observations. origin='fixture' results are from "
            "a local test server and are NOT real-world findings. All access-control "
            "signals are POTENTIAL only: nothing is confirmed without correlated "
            "runtime validation through the Phase 6 operator-approved workflow using "
            "authorized test resources. Private backend implementation and database "
            "operations are NOT claimed from external behaviour. Persona differences "
            "alone are not treated as vulnerabilities; signals are status/field-name "
            "based (not response-body diffs), to avoid dynamic-content false positives."
        ),
    }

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
                      max_pages: int = 25, max_fetches: int = 300) -> MultiPersonaResult:
    engine = BlackBoxDiscoveryEngine()
    per: dict = {}
    for p in personas:
        client = BlackBoxClient(backend, token=p.token, max_fetches=max_fetches)
        res = engine.run(client, base_url, origin=origin, max_pages=max_pages)
        per[p.name] = {"authenticated": p.authenticated, "role": p.role,
                       "result": res, "client": client}
    comparison = compare_personas(per)
    return MultiPersonaResult(base_url=base_url, origin=origin,
                              per_persona=per, comparison=comparison)


def _persona_summary(entry) -> dict:
    res = entry["result"]
    eps = res.endpoints
    return {
        "authenticated": entry["authenticated"], "role": entry["role"],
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
    return {
        "base_url": mpr.base_url,
        "origin": mpr.origin,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "personas": {name: _persona_summary(entry) for name, entry in mpr.per_persona.items()},
        "before_after_authentication": mpr.comparison.get("before_after", {}),
        "endpoint_comparison": mpr.comparison.get("endpoints", []),
        "potential_access_control_signals": {
            "by_type": sig_by_type,
            "signals": mpr.comparison.get("signals", []),
        },
        "provenance_legend": {
            "directly_observed": "ARTEX fetched the endpoint and saw the response",
            "runtime_observation": "a cross-persona behavioural difference was observed",
            "inferred": "derived from a JS string / doc, not fetched",
            "unknown": "no evidence",
        },
        "notice": (
            "Multi-persona black-box observations. origin='fixture' results are from "
            "a local test server and are NOT real-world findings. All access-control "
            "signals are POTENTIAL only: nothing is confirmed without correlated "
            "runtime validation through the Phase 6 operator-approved workflow using "
            "authorized test resources. Private backend implementation and database "
            "operations are NOT claimed from external behaviour."
        ),
    }

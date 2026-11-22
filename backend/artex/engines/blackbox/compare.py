"""Cross-persona comparison for black-box discovery.

Compares the SAME endpoint's observed behaviour across authorized personas to
surface *potential* access-control weaknesses. Every signal carries the runtime
observation that supports it, but NOTHING is marked confirmed — confirmation is
left to the Phase 6 operator-approved validation workflow.
"""
from __future__ import annotations

_ADMIN_HINTS = ("/admin", "/internal", "/manage")
_PARAMISH = ("{", "}", ":")


def _2xx(status) -> bool:
    return isinstance(status, int) and 200 <= status < 300


def compare_personas(per_persona: dict) -> dict:
    """per_persona: {name: {"authenticated": bool, "result": BlackBoxResult}}.

    Returns {"endpoints": [...], "signals": [...], "before_after": {...}}.
    """
    # Gather endpoint observations per persona (directly-observed only).
    obs: dict[str, dict] = {}   # path -> {persona: {status, auth_observed, sensitive_fields, methods}}
    for name, entry in per_persona.items():
        for e in entry["result"].endpoints:
            if e.provenance != "directly_observed":
                continue
            obs.setdefault(e.path, {})[name] = {
                "status": e.status, "auth_observed": e.auth_observed,
                "sensitive_fields": e.sensitive_fields, "methods": e.methods}

    anon = "anonymous"
    endpoints, signals = [], []
    for path, byp in sorted(obs.items()):
        is_admin = any(h in path.lower() for h in _ADMIN_HINTS)
        is_param = any(c in path for c in _PARAMISH)
        reachable_2xx = [n for n, o in byp.items() if _2xx(o["status"])]
        anon_2xx = _2xx(byp.get(anon, {}).get("status"))
        ep_signals = []

        # Exact per-persona observation map supporting any signal on this path.
        obs_map = {n: {"status": o["status"], "auth_observed": o["auth_observed"]}
                   for n, o in byp.items()}

        # Missing authentication: anonymous reaches a sensitive endpoint.
        if anon_2xx and (is_admin or is_param
                         or any(byp[anon].get("sensitive_fields"))):
            ep_signals.append(_sig("missing_authentication",
                                   "anonymous persona received 2xx on a sensitive endpoint", path,
                                   [anon], obs_map))
        # BFLA: a non-admin authenticated persona reaches an admin endpoint that a
        # lower-privilege persona is denied (observed differential).
        if is_admin:
            nonadmin_ok = [n for n in reachable_2xx
                           if n != anon and per_persona[n]["authenticated"]
                           and per_persona[n].get("role") != "admin"]
            denied = [n for n, o in byp.items() if o["status"] in (401, 403)]
            if nonadmin_ok and denied:
                ep_signals.append(_sig("bfla",
                                       f"non-admin persona(s) {nonadmin_ok} reached an admin "
                                       f"endpoint denied to {denied}", path, nonadmin_ok, obs_map))
        # BOLA/IDOR: object-scoped path reachable by multiple user personas.
        if is_param and len([n for n in reachable_2xx if n != anon]) >= 1:
            ep_signals.append(_sig("bola",
                                   "object-scoped endpoint; cross-identity access needs id-based "
                                   "validation with authorized test resources (not performed here)",
                                   path, reachable_2xx, obs_map))
        # Excessive data exposure: sensitive fields in a 2xx response.
        leaked = {n: o["sensitive_fields"] for n, o in byp.items()
                  if _2xx(o["status"]) and o["sensitive_fields"]}
        if leaked:
            ep_signals.append(_sig("excessive_data_exposure",
                                   f"sensitive field NAMES present in 2xx response: {leaked} "
                                   "(field names only; values are redacted and not inspected)",
                                   path, list(leaked), obs_map))

        endpoints.append({
            "path": path, "is_admin": is_admin, "object_scoped": is_param,
            "per_persona": byp, "signals": ep_signals})
        signals.extend(ep_signals)

    # Before/after authentication (anonymous vs any authenticated persona).
    anon_paths = {p for p, byp in obs.items() if _2xx(byp.get(anon, {}).get("status"))}
    auth_paths = {p for p, byp in obs.items()
                  for n, o in byp.items()
                  if n != anon and per_persona[n]["authenticated"] and _2xx(o["status"])}
    before_after = {
        "reachable_anonymous": sorted(anon_paths),
        "reachable_only_authenticated": sorted(auth_paths - anon_paths),
    }
    return {"endpoints": endpoints, "signals": signals, "before_after": before_after}


def _persona_role(per_persona: dict, name: str) -> str:
    return per_persona[name].get("role", "user")


def _sig(kind: str, detail: str, path: str, personas: list, observations: dict) -> dict:
    return {
        "type": kind, "path": path, "detail": detail, "personas": personas,
        "observations": observations,   # exact per-persona {status, auth_observed} supporting this
        "classification": "potential",
        "provenance": "runtime_observation",
        "confirmation": "requires Phase 6 operator-approved validation with authorized "
                        "test resources; NOT confirmed here",
    }

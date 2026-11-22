"""Deterministic access-control checks: RouteModel -> ACFinding list.

Keyed on missing/ineffective controls, never on privacy ("private" or
"undocumented" alone is not a finding). Protected endpoints are reported too, as
`ac_class="protected"`, so a report can distinguish protected from vulnerable.
"""
from __future__ import annotations

from pathlib import Path

from .models import ACFinding, RouteModel

_PUBLIC_PATH_HINTS = ("login", "logout", "register", "signup", "health", "/public",
                      "openapi", "/docs", "redoc", "webhook", "/.well-known",
                      "token", "metrics")
_PUBLIC_NAME_HINTS = ("login", "logout", "register", "signup", "health", "docs",
                      "healthcheck", "health_check")


def _intentionally_public(r: RouteModel) -> bool:
    p = r.path.lower()
    n = r.handler_name.lower()
    return any(h in p for h in _PUBLIC_PATH_HINTS) or any(h == n or h in n for h in _PUBLIC_NAME_HINTS)


def _snippet(file: str, line: int) -> str:
    try:
        lines = Path(file).read_text().splitlines()
        return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""
    except (OSError, UnicodeDecodeError, IndexError):
        return ""


def _evidence(r: RouteModel, *extra_lines: int) -> list[dict]:
    pts = {r.line, r.handler_line, *extra_lines}
    return [{"file": r.file, "line": ln, "snippet": _snippet(r.file, ln)} for ln in sorted(pts)]


def _remediation(weakness: str) -> str:
    return {
        "missing_authentication":
            "Require authentication on this route (e.g. add an auth dependency / "
            "middleware). Fail closed when no valid identity is present.",
        "unauthorized_write":
            "Protect this state-changing route with authentication AND an "
            "authorization check appropriate to the operation.",
        "unprotected_admin":
            "Gate administrative routes behind an explicit role/permission check "
            "(not merely 'authenticated'). Deny non-admin identities with 403.",
        "bfla":
            "Add a function-level authorization check (role/permission) to this "
            "admin route; generic authentication is insufficient.",
        "bola":
            "Enforce object-level ownership: verify the authenticated principal "
            "owns (or may access) the requested object before returning it; "
            "return 403/404 otherwise.",
        "mass_assignment":
            "Bind only an explicit allowlist of fields from the request body; do "
            "not spread client input into the model (no `Model(**payload)`).",
        "excessive_data_exposure":
            "Return an explicit response schema that excludes sensitive/internal "
            "fields instead of the raw record.",
    }.get(weakness, "Add the missing access-control enforcement.")


def _url_expr(r: RouteModel, first_value: str = "obj.id") -> str:
    """Produce a valid Python expression for the request path.

    With path params, emits `'/orders/{order_id}'.format(order_id=obj.id, ...)`;
    otherwise a plain string literal. The first param binds to `first_value`
    (e.g. a created test object's id), others to synthetic placeholders.
    """
    if not r.path_params:
        return repr(r.path)
    kwargs = []
    for i, p in enumerate(r.path_params):
        kwargs.append(f"{p}={first_value}" if i == 0 else f"{p}={'test-' + p!r}")
    return f"{r.path!r}.format({', '.join(kwargs)})"


def _regression_test(r: RouteModel, weakness: str) -> str:
    m = r.method.lower()
    if weakness == "bola":
        return (f"def test_{r.handler_name}_denies_cross_user_access("
                f"client, user_a_headers, user_b_headers):\n"
                f"    obj = create_test_record(owner='user_a')  # ARTEX-created disposable record\n"
                f"    resp = client.{m}({_url_expr(r)}, headers=user_b_headers)\n"
                f"    assert resp.status_code in (403, 404)")
    if weakness in ("bfla", "unprotected_admin"):
        return (f"def test_{r.handler_name}_denies_non_admin(client, ordinary_user_headers):\n"
                f"    resp = client.{m}({_url_expr(r, first_value=repr('test-id'))}, "
                f"headers=ordinary_user_headers)\n"
                f"    assert resp.status_code == 403")
    return (f"def test_{r.handler_name}_requires_auth(client):\n"
            f"    resp = client.{m}({_url_expr(r, first_value=repr('test-id'))})\n"
            f"    assert resp.status_code in (401, 403)")


def _finding(r, weakness, ac_class, severity, priv, behaviour, *,
             auth_missing, authz_insufficient, exposed, extra_lines=(), note="") -> ACFinding:
    return ACFinding(
        weakness=weakness, endpoint=r.path, method=r.method, file=r.file, line=r.line,
        ac_class=ac_class, severity=severity, required_privilege=priv,
        actual_behaviour=behaviour, auth_missing=auth_missing,
        authz_insufficient=authz_insufficient, exposed=exposed,
        source_evidence=_evidence(r, *extra_lines),
        remediation=_remediation(weakness), regression_test=_regression_test(r, weakness),
        inference_note=note,
    )


def analyze_route(r: RouteModel) -> list[ACFinding]:
    out: list[ACFinding] = []
    public = _intentionally_public(r)

    # 1. Missing authentication (not for intentionally public routes, and only
    #    when the parser can actually resolve auth/middleware for this route).
    if not r.authenticated and not public and r.auth_detectable:
        if r.is_admin_route:
            out.append(_finding(
                r, "unprotected_admin", "source_weakness", "critical", "administrator",
                "administrative route reachable with no authentication dependency",
                auth_missing=True, authz_insufficient=True,
                exposed="administrative functionality"))
        elif r.writes:
            out.append(_finding(
                r, "unauthorized_write", "source_weakness", "high", "authenticated user",
                f"{r.method} state-changing route has no authentication dependency",
                auth_missing=True, authz_insufficient=True,
                exposed="unauthorized create/update/delete"))
        else:
            out.append(_finding(
                r, "missing_authentication", "source_weakness", "medium", "authenticated user",
                "route returns data with no authentication dependency",
                auth_missing=True, authz_insufficient=False, exposed="data without authentication"))
        return out  # auth absent dominates; deeper authz checks are moot

    # 2. BFLA — admin route gated only by generic authentication.
    if r.is_admin_route and r.authenticated and not (r.authz_role_deps or r.role_check or r.has_403):
        out.append(_finding(
            r, "bfla", "source_weakness", "high", "administrator",
            "admin route authenticated but has no role/permission check",
            auth_missing=False, authz_insufficient=True,
            exposed="administrator-only functionality",
            extra_lines=(r.handler_line,)))

    # 3. BOLA/IDOR — object fetched by id without ownership enforcement.
    if (r.path_params and r.fetches_by_id and not r.ownership_check
            and not r.authz_role_deps and not public):
        out.append(_finding(
            r, "bola", "potential", "high", "resource owner",
            "object fetched by id with no visible ownership/tenant check",
            auth_missing=False, authz_insufficient=True,
            exposed="another user's object (IDOR)",
            note="Ownership may be enforced in a downstream service/query; requires "
                 "runtime validation to confirm."))

    # 4. Mass assignment.
    if r.writes and r.mass_assignment:
        out.append(_finding(
            r, "mass_assignment", "potential", "medium", "authenticated user",
            "request body appears spread into a model (no field allowlist)",
            auth_missing=False, authz_insufficient=False,
            exposed="unintended field writes (e.g. role/owner escalation)",
            note="Confirm which fields are bound; some may be filtered by the model."))

    # 5. Excessive data exposure.
    if r.method == "GET" and r.response_model is None and (r.sensitive_return or r.fetches_by_id):
        cls = "source_weakness" if r.sensitive_return else "potential"
        sev = "high" if r.sensitive_return else "medium"
        out.append(_finding(
            r, "excessive_data_exposure", cls, sev, "authenticated user",
            "returns an unshaped record (no response schema) "
            + ("including sensitive fields" if r.sensitive_return else ""),
            auth_missing=False, authz_insufficient=False,
            exposed="sensitive/internal fields" if r.sensitive_return else "full record fields",
            note=None if r.sensitive_return else "Confirm whether the serializer drops sensitive fields."))

    # 6. Nothing flagged. If the parser could not resolve auth for this route,
    #    report it as inconclusive (route discovered, auth undetermined) rather
    #    than claiming it is protected. Otherwise report it as protected.
    if not out:
        priv = "administrator" if r.is_admin_route else ("resource owner" if r.path_params else "authenticated user")
        if not r.auth_detectable and not r.authenticated:
            f = _finding(
                r, "undetermined_auth", "inconclusive", "info", priv,
                "route discovered; auth/middleware not resolvable by the static parser "
                f"({r.framework}/{r.analysis_depth}) — requires runtime validation",
                auth_missing=False, authz_insufficient=False, exposed="unknown",
                note="static parser cannot resolve router-level middleware for this framework")
        else:
            f = _finding(
                r, "protected", "protected", "info", priv,
                "effective authentication/authorization controls present",
                auth_missing=False, authz_insufficient=False, exposed="none")
        f.remediation = ""
        f.regression_test = ""
        out.append(f)
    return out


def analyze_routes(routes: list[RouteModel]) -> list[ACFinding]:
    findings: list[ACFinding] = []
    for r in routes:
        findings.extend(analyze_route(r))
    return findings

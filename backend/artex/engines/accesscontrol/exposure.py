"""Exposure-path reconstruction.

Builds the chain public entry -> route -> auth middleware -> authz checks ->
controller -> service -> db query -> data, marking the first node where an
access control is missing or ineffective (the break point).
"""
from __future__ import annotations

from .models import ExposurePath, PathNode, RouteModel


def build_path(r: RouteModel) -> ExposurePath:
    nodes: list[PathNode] = []

    nodes.append(PathNode("public_entry", f"{r.method} {r.path}", present=True))
    nodes.append(PathNode("route", f"{r.handler_name}()", present=True, file=r.file, line=r.line))

    auth_present = r.authenticated
    nodes.append(PathNode(
        "auth_middleware",
        ", ".join(r.auth_deps) if auth_present else "none",
        present=auth_present, file=r.file, line=r.handler_line))

    authz_present = bool(r.authz_role_deps or r.role_check or r.ownership_check or r.has_403)
    nodes.append(PathNode(
        "authz_check",
        ", ".join(r.authz_role_deps) or ("in-handler check" if authz_present else "none"),
        present=authz_present, file=r.file, line=r.handler_line))

    nodes.append(PathNode("controller", r.handler_name, present=True, file=r.file, line=r.handler_line))
    # service node is inferred: ARTEX did not resolve the concrete service call.
    nodes.append(PathNode("service", "handler logic", present=True, evidenced=False))
    # db node is evidenced only when a fetch/query was actually observed in source.
    nodes.append(PathNode(
        "db_query",
        "fetch-by-id" if r.fetches_by_id else "query (inferred)",
        present=True, file=r.file if r.fetches_by_id else None,
        line=r.handler_line if r.fetches_by_id else None,
        evidenced=r.fetches_by_id))
    # data node is evidenced only when an explicit response_model was declared.
    nodes.append(PathNode(
        "data",
        (r.response_model or "unshaped record (inferred)"),
        present=True, evidenced=r.response_model is not None))

    # Break point = first control node that is missing/ineffective.
    break_point = None
    if not auth_present:
        break_point = "auth_middleware"
    elif r.is_admin_route and not authz_present:
        break_point = "authz_check"
    elif r.path_params and r.fetches_by_id and not r.ownership_check and not r.authz_role_deps:
        break_point = "authz_check"
    elif r.response_model is None and (r.sensitive_return or r.fetches_by_id):
        break_point = "data"

    path = ExposurePath(endpoint=r.path, method=r.method, nodes=nodes, break_point=break_point)
    path.explanation = _explain(r, break_point)
    return path


def _explain(r: RouteModel, break_point: str | None) -> str:
    if break_point is None:
        return (f"{r.method} {r.path} is reached through its handler "
                f"{r.handler_name}() and appears to enforce authentication and "
                f"authorization before returning data.")
    if break_point == "auth_middleware":
        return (f"A request to {r.method} {r.path} reaches {r.handler_name}() with "
                f"no authentication dependency in the signature, so an "
                f"unauthenticated caller is not stopped before the handler runs.")
    if break_point == "authz_check":
        if r.is_admin_route:
            return (f"{r.method} {r.path} authenticates the caller but performs no "
                    f"role/permission check, so any authenticated user reaches "
                    f"administrator functionality in {r.handler_name}().")
        return (f"{r.method} {r.path} fetches an object by id "
                f"({', '.join(r.path_params)}) without a visible ownership/tenant "
                f"check, so one user may read another user's object (IDOR).")
    if break_point == "data":
        return (f"{r.method} {r.path} returns the record without an explicit "
                f"response schema, potentially exposing sensitive or internal fields.")
    return ""

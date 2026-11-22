"""Express / Node (JavaScript & TypeScript) route parser (Stage H).

Parses the *call structure* of `app.METHOD(path, ...middleware, handler)` and
`router.METHOD(...)` — not superficial text matching. It extracts the path, the
ordered middleware/handler argument list, and classifies each middleware by name
(auth vs role). `analysis_depth="structural"`.
"""
from __future__ import annotations

import re

from ..models import RouteModel
from .base import balanced_slice, classify_middleware, line_of, split_top_level_args

_METHODS = ("get", "post", "put", "patch", "delete", "all", "head", "options")
_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.(" + "|".join(_METHODS) + r")\s*\(", re.I)
_IDENT_RE = re.compile(r"^([A-Za-z_$][\w$.]*)")
_PARAM_RE = re.compile(r":(\w+)")
_SENSITIVE = {"password", "passwd", "secret", "token", "apikey", "api_key", "ssn",
              "creditcard", "credit_card", "cvv"}


def _is_string_literal(arg: str) -> str | None:
    a = arg.strip()
    if len(a) >= 2 and a[0] in "\"'`" and a[-1] == a[0]:
        return a[1:-1]
    return None


def _middleware_name(arg: str) -> str | None:
    a = arg.strip()
    if "=>" in a or a.startswith("function") or a.startswith("async"):
        return None  # inline handler, not a named middleware
    m = _IDENT_RE.match(a)
    return m.group(1) if m else None


class ExpressParser:
    language = "javascript"
    frameworks = ("express",)

    def handles(self, filename: str, code: str) -> bool:
        if not filename.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")):
            return False
        return bool(_CALL_RE.search(code)) and (
            "express" in code or "require(" in code or "router" in code.lower()
            or "app." in code)

    def parse_source(self, code: str, filename: str) -> list[RouteModel]:
        language = "typescript" if filename.endswith((".ts", ".tsx")) else "javascript"
        routes: list[RouteModel] = []
        for m in _CALL_RE.finditer(code):
            obj, method = m.group(1), m.group(2).lower()
            open_paren = m.end() - 1
            inner, _ = balanced_slice(code, open_paren)
            args = split_top_level_args(inner)
            if not args:
                continue
            path = _is_string_literal(args[0])
            if path is None:
                continue  # not a path-based route (e.g. app.use(mw))
            rest = args[1:]
            if not rest:
                continue
            handler = rest[-1]
            middleware = rest[:-1]
            handler_name = _middleware_name(handler) or "anonymous"

            r = RouteModel(
                path=path, method=method.upper(), file=filename,
                line=line_of(code, m.start()), handler_name=handler_name,
                handler_line=line_of(code, m.start()),
                framework="express", language=language, analysis_depth="structural",
                auth_detectable=True,  # middleware list is explicit in the call
            )
            r.path_params = _PARAM_RE.findall(path)
            r.is_admin_route = "admin" in path.lower() or "admin" in handler_name.lower()
            r.is_internal_route = any(s in path.lower() for s in ("/internal", "/_", "/private"))
            for mw in middleware:
                name = _middleware_name(mw)
                if not name:
                    continue
                is_auth, is_role = classify_middleware(name)
                if is_auth:
                    r.auth_deps.append(name)
                if is_role:
                    r.authz_role_deps.append(name)
            # lightweight body signals from the handler argument text
            low = handler.lower()
            r.role_check = any(h in low for h in ("isadmin", ".role", "hasrole"))
            r.ownership_check = any(h in low for h in ("userid", "owner", "req.user.id", "tenant"))
            r.has_403 = "403" in handler or "forbidden" in low
            r.sensitive_return = any(s in low for s in _SENSITIVE)
            r.fetches_by_id = bool(r.path_params) and ("findbyid" in low or "params" in low
                                                       or ".get(" in low or "where" in low)
            routes.append(r)
        return routes

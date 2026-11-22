"""Go route parser (Stage H) — net/http, chi, gin, echo.

Extracts routes structurally from `mux.HandleFunc(...)`, `r.Get(...)`,
`router.GET(...)`, etc. Go middleware is usually applied at the router/group
level and is not reliably resolvable from a single call, so `auth_detectable` is
False: the analyzer records the route but does NOT assert that auth is missing
(avoiding false positives). Auth status for Go routes is reported as
undetermined/inconclusive until runtime-validated.
"""
from __future__ import annotations

import re

from ..models import RouteModel
from .base import balanced_slice, line_of, split_top_level_args

_METHODS = ("Get", "Post", "Put", "Patch", "Delete", "GET", "POST", "PUT",
            "PATCH", "DELETE", "Handle", "HandleFunc", "Any")
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\.(" + "|".join(_METHODS) + r")\s*\(")
_PARAM_RE = re.compile(r"[:{]\*?(\w+)\}?")


def _is_string_literal(arg: str) -> str | None:
    a = arg.strip()
    if len(a) >= 2 and a[0] in '"`' and a[-1] == a[0]:
        return a[1:-1]
    return None


def _method_of(name: str) -> str:
    n = name.lower()
    if n in ("handle", "handlefunc", "any"):
        return "ANY"
    return name.upper()


class GoParser:
    language = "go"
    frameworks = ("nethttp", "chi", "gin", "echo")

    def handles(self, filename: str, code: str) -> bool:
        return filename.endswith(".go") and bool(_CALL_RE.search(code))

    def parse_source(self, code: str, filename: str) -> list[RouteModel]:
        routes: list[RouteModel] = []
        for m in _CALL_RE.finditer(code):
            method_name = m.group(2)
            inner, _ = balanced_slice(code, m.end() - 1)
            args = split_top_level_args(inner)
            if not args:
                continue
            path = _is_string_literal(args[0])
            if path is None or not path.startswith("/"):
                continue
            handler = args[-1].strip() if len(args) > 1 else "handler"
            r = RouteModel(
                path=path, method=_method_of(method_name), file=filename,
                line=line_of(code, m.start()), handler_name=handler[:60],
                handler_line=line_of(code, m.start()),
                framework="go", language="go", analysis_depth="structural",
                auth_detectable=False,  # router-level middleware not resolved here
            )
            r.path_params = _PARAM_RE.findall(path)
            r.is_admin_route = "admin" in path.lower()
            r.is_internal_route = any(s in path.lower() for s in ("/internal", "/_", "/private"))
            routes.append(r)
        return routes

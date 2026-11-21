"""Static access-control analyzer (Python / FastAPI / Flask, via `ast`).

Deterministically extracts routes and the access-control features of each
handler: authentication dependencies, role/authorization checks, ownership
checks, object-id fetches, mass-assignment, and response shaping. This is real
source-to-handler analysis (not pattern-free scanning); every route records the
exact file and line.

Other frameworks (Express/Django/Spring) are future analyzers behind the same
`SourceAnalyzer` protocol.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Protocol

from .models import RouteModel

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_PATH_PARAM = re.compile(r"\{(\w+)\}|<(?:\w+:)?(\w+)>")  # FastAPI {id} and Flask <id>

# Dependency-name heuristics.
_AUTH_HINTS = ("auth", "current_user", "current_account", "get_user", "require_user",
               "require_login", "verify_token", "get_current", "login_required",
               "require_operator", "require_admin", "require_role", "get_token",
               "session_user", "logged_in")
_ROLE_HINTS = ("admin", "role", "permission", "operator", "scope", "superuser")
_OWNER_ATTRS = {"owner_id", "user_id", "account_id", "tenant_id", "owner", "org_id"}
_SENSITIVE_KEYS = {"password", "passwd", "secret", "token", "api_key", "ssn",
                   "credit_card", "card_number", "cvv", "private_key"}


class SourceAnalyzer(Protocol):
    def analyze_tree(self, root: str) -> list[RouteModel]: ...


def _is_depends(node: ast.AST) -> str | None:
    """If node is Depends(<x>), return the dependency callable's dotted name."""
    if isinstance(node, ast.Call) and _name_of(node.func) in ("Depends", "Security"):
        if node.args:
            return _name_of(node.args[0])
    return None


def _name_of(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return ""


def _classify_dep(name: str) -> tuple[bool, bool]:
    low = name.lower()
    is_auth = any(h in low for h in _AUTH_HINTS)
    is_role = any(h in low for h in _ROLE_HINTS)
    return is_auth or is_role, is_role


class FastAPIPythonAnalyzer:
    name = "fastapi_python"

    def analyze_tree(self, root: str) -> list[RouteModel]:
        routes: list[RouteModel] = []
        for py in sorted(Path(root).rglob("*.py")):
            try:
                code = py.read_text()
            except (OSError, UnicodeDecodeError):
                continue
            routes.extend(self.analyze_source(code, str(py)))
        return routes

    def analyze_source(self, code: str, filename: str) -> list[RouteModel]:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []
        routes: list[RouteModel] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                r = self._route_from_decorator(dec, node, filename)
                if r is not None:
                    routes.append(r)
        return routes

    def _route_from_decorator(self, dec, func, filename) -> RouteModel | None:
        if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
            return None
        attr = dec.func.attr.lower()
        if attr in HTTP_METHODS:
            method = attr.upper()
        elif attr == "route":
            method = self._flask_method(dec)
        else:
            return None
        path = self._first_str(dec.args)
        if path is None:
            return None

        r = RouteModel(
            path=path, method=method, file=filename, line=dec.lineno,
            handler_name=func.name, handler_line=func.lineno,
            response_model=self._kw_name(dec, "response_model"),
        )
        r.path_params = [g[0] or g[1] for g in _PATH_PARAM.findall(path)]
        r.is_admin_route = "admin" in path.lower() or "admin" in func.name.lower()
        r.is_internal_route = any(s in path.lower() for s in ("/internal", "/_", "/private"))

        self._scan_signature(func, r)
        self._scan_body(func, r)
        return r

    @staticmethod
    def _flask_method(dec) -> str:
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
                for m in ("DELETE", "PUT", "PATCH", "POST"):
                    if m in [x.upper() for x in methods]:
                        return m
                return "GET"
        return "GET"

    @staticmethod
    def _first_str(args) -> str | None:
        for a in args:
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                return a.value
        return None

    @staticmethod
    def _kw_name(dec, key) -> str | None:
        for kw in dec.keywords:
            if kw.arg == key:
                return _name_of(kw.value)
        return None

    def _scan_signature(self, func, r: RouteModel) -> None:
        args = func.args
        all_args = list(args.args) + list(args.kwonlyargs)
        # defaults line up with the tail of posonly+args; kwonly have kw_defaults.
        defaults = list(args.defaults)
        pos = list(args.posonlyargs) + list(args.args)
        for a, d in zip(pos[len(pos) - len(defaults):], defaults):
            dep = _is_depends(d)
            if dep:
                is_auth, is_role = _classify_dep(dep)
                if is_auth:
                    r.auth_deps.append(dep)
                if is_role:
                    r.authz_role_deps.append(dep)
        for a, d in zip(args.kwonlyargs, args.kw_defaults):
            if d is None:
                continue
            dep = _is_depends(d)
            if dep:
                is_auth, is_role = _classify_dep(dep)
                if is_auth:
                    r.auth_deps.append(dep)
                if is_role:
                    r.authz_role_deps.append(dep)

    def _scan_body(self, func, r: RouteModel) -> None:
        for n in ast.walk(func):
            # 403 raised
            if isinstance(n, ast.Raise) and "403" in ast.dump(n):
                r.has_403 = True
            if isinstance(n, ast.Attribute) and n.attr in ("is_admin", "is_superuser", "role", "roles"):
                r.role_check = True
            # ownership comparison
            if isinstance(n, ast.Compare):
                for side in [n.left, *n.comparators]:
                    if isinstance(side, ast.Attribute) and side.attr in _OWNER_ATTRS:
                        r.ownership_check = True
            # object fetch by id
            if isinstance(n, ast.Call):
                fn = _name_of(n.func)
                if fn in ("get", "filter", "filter_by", "where", "query", "first", "one", "scalar"):
                    if r.path_params and self._uses_param(n, r.path_params):
                        r.fetches_by_id = True
                    elif fn in ("get",) and len(n.args) >= 2:
                        r.fetches_by_id = True
                # mass assignment: Model(**something) or update(**something)
                if any(isinstance(k, ast.keyword) and k.arg is None for k in n.keywords):
                    r.mass_assignment = True
                if fn in ("model_validate", "update") and n.args:
                    pass
            # sensitive return keys
            if isinstance(n, ast.Return) and n.value is not None:
                if self._returns_sensitive(n.value):
                    r.sensitive_return = True

    @staticmethod
    def _uses_param(call, params) -> bool:
        for sub in ast.walk(call):
            if isinstance(sub, ast.Name) and sub.id in params:
                return True
        return False

    @staticmethod
    def _returns_sensitive(value) -> bool:
        for sub in ast.walk(value):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                if sub.value.lower() in _SENSITIVE_KEYS:
                    return True
            if isinstance(sub, ast.Attribute) and sub.attr in _SENSITIVE_KEYS:
                return True
        return False

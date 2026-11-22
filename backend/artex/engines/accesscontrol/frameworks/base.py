"""Framework-parser architecture (Phase 7, Stage H).

A `FrameworkParser` extracts real routes + access-control features from source
for one language/framework family. Parsers are registered and dispatched by file
and content. Each route records its `framework`, `language`, and `analysis_depth`
("ast" for a real syntax-tree parse, "structural" for a call-structure parse) so
reports never overstate how a route was understood. Languages with no parser yet
are *detected* (reported) but never produce fabricated routes.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..models import RouteModel

# Shared dependency/middleware name heuristics (used by several parsers).
AUTH_HINTS = ("auth", "authenticate", "authenticated", "current_user", "current_account",
              "require_user", "require_login", "login_required", "loginrequired",
              "ensureloggedin", "isauthenticated", "verify_token", "verifytoken",
              "jwt", "passport", "bearer", "session", "require_operator", "get_current")
ROLE_HINTS = ("admin", "role", "permission", "operator", "scope", "superuser", "authorize",
              "hasrole", "requireadmin", "isadmin", "rbac")


def classify_middleware(name: str) -> tuple[bool, bool]:
    low = name.lower()
    return (any(h in low for h in AUTH_HINTS) or any(h in low for h in ROLE_HINTS),
            any(h in low for h in ROLE_HINTS))


@runtime_checkable
class FrameworkParser(Protocol):
    language: str
    frameworks: tuple[str, ...]

    def handles(self, filename: str, code: str) -> bool: ...
    def parse_source(self, code: str, filename: str) -> list[RouteModel]: ...


def line_of(code: str, index: int) -> int:
    return code.count("\n", 0, index) + 1


def split_top_level_args(arg_str: str) -> list[str]:
    """Split a call's argument list on top-level commas, respecting (), [], {},
    and single/double/back quotes. Returns trimmed argument source strings."""
    args, depth, buf = [], 0, []
    quote = None
    i = 0
    while i < len(arg_str):
        c = arg_str[i]
        if quote:
            buf.append(c)
            if c == "\\" and i + 1 < len(arg_str):
                buf.append(arg_str[i + 1]); i += 2; continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c; buf.append(c)
        elif c in "([{":
            depth += 1; buf.append(c)
        elif c in ")]}":
            depth -= 1; buf.append(c)
        elif c == "," and depth == 0:
            args.append("".join(buf).strip()); buf = []
        else:
            buf.append(c)
        i += 1
    if "".join(buf).strip():
        args.append("".join(buf).strip())
    return args


def balanced_slice(code: str, open_index: int) -> tuple[str, int]:
    """Given the index of an opening '(', return (inner_text, index_after_close)."""
    assert code[open_index] == "("
    depth, i, quote = 0, open_index, None
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                i += 2; continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return code[open_index + 1:i], i + 1
        i += 1
    return code[open_index + 1:], len(code)

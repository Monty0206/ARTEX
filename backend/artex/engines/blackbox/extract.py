"""Deterministic extractors for black-box discovery (HTML / JS / OpenAPI).

Pure functions over real response bodies. They produce *candidates* (inferred)
that the engine then corroborates by actually fetching (directly observed).
Nothing here fabricates an endpoint that is not present in the response text.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

# ---- HTML ------------------------------------------------------------------

_HREF_SRC = re.compile(r"""(?:href|src)\s*=\s*["']([^"'#?]+)["']""", re.I)
_SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_ATTR = re.compile(r"""(\w+)\s*=\s*["']([^"']*)["']""")
_INPUT = re.compile(r"<input\b([^>]*)>", re.I)
_META_GEN = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""", re.I)


def same_host(url: str, base: str) -> bool:
    return urlsplit(url).hostname == urlsplit(base).hostname


def extract_links(html: str, base: str) -> list[str]:
    out = []
    for m in _HREF_SRC.finditer(html or ""):
        u = urljoin(base, m.group(1))
        if u.startswith(("http://", "https://")):
            out.append(u)
    return _dedupe(out)


def extract_script_urls(html: str, base: str) -> list[str]:
    return _dedupe(urljoin(base, m.group(1)) for m in _SCRIPT_SRC.finditer(html or ""))


_ABS_URL = re.compile(r"""https?://[A-Za-z0-9.\-]+(?::\d+)?[/\w\-.~:?#\[\]@!$&'()*+,;=%]*""")


def extract_references(text: str, base: str) -> list[str]:
    """All absolute http(s) URL references in HTML or JS (same- and cross-host),
    plus resolved href/src links. Used to inventory discovered hosts."""
    out = list(_ABS_URL.findall(text or ""))
    for m in _HREF_SRC.finditer(text or ""):
        u = urljoin(base, m.group(1))
        if u.startswith(("http://", "https://")):
            out.append(u)
    return _dedupe(out)


def extract_forms(html: str, base: str) -> list[dict]:
    forms = []
    for m in _FORM.finditer(html or ""):
        attrs = dict(_ATTR.findall(m.group(1)))
        inputs = []
        has_password = False
        for im in _INPUT.finditer(m.group(2)):
            ia = dict(_ATTR.findall(im.group(1)))
            inputs.append({"name": ia.get("name"), "type": ia.get("type", "text")})
            if ia.get("type", "").lower() == "password":
                has_password = True
        forms.append({
            "action": urljoin(base, attrs.get("action", "")),
            "method": (attrs.get("method") or "GET").upper(),
            "inputs": inputs, "is_login": has_password,
        })
    return forms


def meta_generator(html: str) -> str | None:
    m = _META_GEN.search(html or "")
    return m.group(1) if m else None


# ---- JavaScript ------------------------------------------------------------

_API_STRING = re.compile(r"""["'`](/(?:api|v\d+|graphql|rest|internal|admin)[\w\-/.{}:$]*)["'`]""")
_FETCH = re.compile(r"""fetch\s*\(\s*["'`]([^"'`]+)["'`]""", re.I)
_AXIOS = re.compile(r"""axios\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]""", re.I)
_URL_KEY = re.compile(r"""\b(?:url|endpoint|uri)\s*:\s*["'`]([^"'`]+)["'`]""", re.I)
_METHOD_NEAR = re.compile(r"""method\s*:\s*["'`](get|post|put|patch|delete)["'`]""", re.I)
_ROUTE_PATH = re.compile(r"""\bpath\s*:\s*["'`](/[\w\-/:{}.]*)["'`]""")
_JSX_ROUTE = re.compile(r"""<Route[^>]+path\s*=\s*["'`]([^"'`]+)["'`]""", re.I)


def extract_api_candidates(js: str) -> list[dict]:
    """Return [{path, method, via}] candidate API calls found in JS text."""
    js = js or ""
    found: dict[tuple[str, str], dict] = {}

    def add(path, method, via):
        p = path.split("?")[0]
        if not p.startswith("/"):
            return
        key = (p, method)
        found.setdefault(key, {"path": p, "method": method, "via": via})

    for m in _AXIOS.finditer(js):
        add(m.group(2), m.group(1).upper(), "axios")
    for m in _FETCH.finditer(js):
        # look ahead a little for a method: '...'
        tail = js[m.end():m.end() + 120]
        mm = _METHOD_NEAR.search(tail)
        add(m.group(1), (mm.group(1).upper() if mm else "GET"), "fetch")
    for m in _URL_KEY.finditer(js):
        add(m.group(1), "GET", "config")
    for m in _API_STRING.finditer(js):
        add(m.group(1), "GET", "string")
    return list(found.values())


def extract_frontend_routes(js: str) -> list[str]:
    js = js or ""
    routes = set()
    for m in _ROUTE_PATH.finditer(js):
        routes.add(m.group(1))
    for m in _JSX_ROUTE.finditer(js):
        if m.group(1).startswith("/"):
            routes.add(m.group(1))
    return sorted(routes)


# ---- OpenAPI / Swagger -----------------------------------------------------

def parse_openapi(spec: dict) -> list[dict]:
    """Extract [{path, method, params, summary}] from an OpenAPI 3 / Swagger 2 doc."""
    out = []
    if not isinstance(spec, dict):
        return out
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return out
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            params = []
            if isinstance(op, dict):
                for p in op.get("parameters", []) or []:
                    if isinstance(p, dict) and p.get("name"):
                        params.append({"name": p["name"], "in": p.get("in")})
            out.append({"path": path, "method": method.upper(),
                        "params": params,
                        "summary": (op.get("summary") if isinstance(op, dict) else "") or ""})
    return out


# ---- misc ------------------------------------------------------------------

def _dedupe(seq) -> list[str]:
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x); out.append(x)
    return out

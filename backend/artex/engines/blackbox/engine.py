"""Black-box application discovery engine (authorized-URL, no source upload).

Drives the gate-routed `BlackBoxClient` to: crawl same-scope pages, discover and
analyze JS bundles, extract API candidates and frontend routes, discover
OpenAPI/Swagger and GraphQL, observe authentication behaviour, fingerprint tech,
map frontend→API relationships, and build an application intelligence graph with
explicit provenance. It never writes, never leaves scope (the gate enforces it),
and never labels anything confirmed-vulnerable — it identifies where deeper,
operator-approved authorization testing is warranted.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from . import extract
from .fingerprint import fingerprint
from .graph import DIRECTLY_OBSERVED, INFERRED, AppGraph

DEFAULT_DOC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs",
                     "/swagger/v1/swagger.json", "/.well-known/openapi.json"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql"]
SENSITIVE_PATH_HINTS = ("/admin", "/account", "/me", "/users", "/user/", "/tenant",
                        "/org", "/billing", "/files", "/file/", "/download", "/internal")
SENSITIVE_FIELDS = ("password", "ssn", "token", "secret", "api_key", "apikey",
                    "credit_card", "card_number", "cvv", "email", "phone")
_PARAMISH = ("{", "}", ":")


@dataclass
class EndpointObs:
    path: str
    methods: list[str] = field(default_factory=list)
    status: int | None = None
    auth_observed: str = "unknown"      # public | protected | not_found | unknown
    content_type: str | None = None
    provenance: str = INFERRED
    sources: list[str] = field(default_factory=list)   # openapi | js:<bundle> | frontend
    params: list[dict] = field(default_factory=list)
    sensitive_fields: list[str] = field(default_factory=list)
    warrants_testing: bool = False
    reasons: list[str] = field(default_factory=list)
    evidence_sha256: str | None = None
    notes: str = ""


@dataclass
class BlackBoxResult:
    base_url: str
    origin: str
    pages: list[str] = field(default_factory=list)
    bundles: list[str] = field(default_factory=list)
    frontend_routes: list[str] = field(default_factory=list)
    endpoints: list[EndpointObs] = field(default_factory=list)
    openapi: dict | None = None
    graphql: dict | None = None
    fingerprint: dict = field(default_factory=dict)
    auth_flow: dict = field(default_factory=dict)
    graph: dict = field(default_factory=dict)
    refused: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class BlackBoxDiscoveryEngine:
    name = "blackbox_discovery"

    def run(self, client, base_url: str, *, origin: str = "fixture",
            max_pages: int = 25, doc_paths=None) -> BlackBoxResult:
        res = BlackBoxResult(base_url=base_url, origin=origin)
        g = AppGraph()
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}"
        endpoints: dict[str, EndpointObs] = {}

        # --- 1. crawl same-host pages (BFS) ---
        seen, queue = set(), [base_url]
        first_page_ex = None
        while queue and len(res.pages) < max_pages:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            ex = client.fetch(url)
            if ex.refused:
                res.refused.append({"url": url, "reason": ex.refused_reason})
                continue
            if first_page_ex is None:
                first_page_ex = ex
            ctype = ex.content_type or ""
            res.pages.append(url)
            g.node(f"page:{url}", "page", url, DIRECTLY_OBSERVED, status=ex.status)
            if "html" in ctype and ex.text:
                for link in extract.extract_links(ex.text, url):
                    if extract.same_host(link, base_url) and link not in seen:
                        queue.append(link)
                for s in extract.extract_script_urls(ex.text, url):
                    if s not in res.bundles and extract.same_host(s, base_url):
                        res.bundles.append(s)
                        g.node(f"bundle:{s}", "bundle", s, INFERRED)
                        g.edge(f"page:{url}", f"bundle:{s}", "references", DIRECTLY_OBSERVED)
                forms = extract.extract_forms(ex.text, url)
                login = next((f for f in forms if f["is_login"]), None)
                if login and not res.auth_flow:
                    res.auth_flow = {"login_form": login["action"], "method": login["method"],
                                     "fields": [i["name"] for i in login["inputs"]]}
                    g.node("auth:login_form", "auth", login["action"], DIRECTLY_OBSERVED)

        # --- 2. JS bundles: fetch + extract API candidates + routes ---
        for b in list(res.bundles):
            ex = client.fetch(b)
            if ex.refused or not ex.text:
                continue
            g.node(f"bundle:{b}", "bundle", b, DIRECTLY_OBSERVED, bytes=len(ex.text))
            for cand in extract.extract_api_candidates(ex.text):
                eo = self._cand(endpoints, cand["path"], f"js:{b.rsplit('/', 1)[-1]}")
                if cand["method"] not in eo.methods:
                    eo.methods.append(cand["method"])
                g.node(f"endpoint:{eo.path}", "endpoint", eo.path, INFERRED)
                g.edge(f"bundle:{b}", f"endpoint:{eo.path}", "calls", INFERRED)
            for r in extract.extract_frontend_routes(ex.text):
                if r not in res.frontend_routes:
                    res.frontend_routes.append(r)

        # --- 3. OpenAPI / Swagger discovery ---
        for p in (doc_paths or DEFAULT_DOC_PATHS):
            ex = client.fetch(urljoin(root + "/", p.lstrip("/")))
            if ex.refused:
                continue
            if ex.ok and isinstance(ex.json, dict) and ("openapi" in ex.json or "swagger" in ex.json):
                parsed = extract.parse_openapi(ex.json)
                res.openapi = {"doc": p, "endpoint_count": len(parsed),
                               "title": (ex.json.get("info", {}) or {}).get("title")}
                for item in parsed:
                    eo = self._cand(endpoints, item["path"], "openapi")
                    if item["method"] not in eo.methods:
                        eo.methods.append(item["method"])
                    eo.params = item.get("params", eo.params)
                g.node("doc:openapi", "endpoint", p, DIRECTLY_OBSERVED, doc_type="openapi")
                break

        # --- 4. GraphQL detection (read-only; introspection needs POST) ---
        for p in GRAPHQL_PATHS:
            ex = client.fetch(urljoin(root + "/", p.lstrip("/")))
            if ex.refused:
                continue
            body = (ex.text or "") + str(ex.json or "")
            if ex.status in (200, 400, 405) and ("graphql" in body.lower()
                                                 or "query" in body.lower() or ex.status == 400):
                res.graphql = {"endpoint": p, "status": ex.status,
                               "note": "schema introspection requires an authorized POST "
                                       "(not performed in read-only discovery)"}
                g.node(f"endpoint:{p}", "endpoint", p, DIRECTLY_OBSERVED, graphql=True)
                break

        # --- 5. observe concrete (non-templated) endpoints ---
        for eo in endpoints.values():
            if any(c in eo.path for c in _PARAMISH):
                eo.notes = "templated path; needs an authorized test id to validate"
                continue
            ex = client.fetch(urljoin(root + "/", eo.path.lstrip("/")))
            if ex.refused:
                continue
            eo.status = ex.status
            eo.content_type = ex.content_type
            eo.provenance = DIRECTLY_OBSERVED
            eo.evidence_sha256 = ex.evidence.get("original_sha256")
            if ex.status in (401, 403):
                eo.auth_observed = "protected"
            elif ex.ok:
                eo.auth_observed = "public"
                if isinstance(ex.json, dict):
                    eo.sensitive_fields = [f for f in SENSITIVE_FIELDS if f in ex.json]
            elif ex.status == 404:
                eo.auth_observed = "not_found"
            g.node(f"endpoint:{eo.path}", "endpoint", eo.path, DIRECTLY_OBSERVED,
                   status=ex.status, auth=eo.auth_observed)
            if eo.auth_observed == "protected":
                g.node(f"auth:{eo.path}", "auth", "authn/authz required", DIRECTLY_OBSERVED)
                g.edge(f"endpoint:{eo.path}", f"auth:{eo.path}", "guards", DIRECTLY_OBSERVED)

        # --- 6. fingerprint (from the first page) ---
        if first_page_ex is not None:
            res.fingerprint = fingerprint(first_page_ex.headers, first_page_ex.text)
            wa = first_page_ex.headers.get("www-authenticate")
            if wa:
                res.auth_flow.setdefault("www_authenticate", wa)

        # --- 7. access-control prioritization ---
        for eo in endpoints.values():
            self._prioritize(eo)
        res.endpoints = sorted(endpoints.values(),
                               key=lambda e: (not e.warrants_testing, e.path))

        res.graph = g.to_dict()
        res.notes.append("No endpoint is labelled vulnerable; items marked "
                         "warrants_testing require operator-approved authorization validation.")
        return res

    # ---- helpers ----

    @staticmethod
    def _cand(endpoints: dict, path: str, source: str) -> EndpointObs:
        eo = endpoints.get(path)
        if eo is None:
            eo = EndpointObs(path=path)
            endpoints[path] = eo
        if source not in eo.sources:
            eo.sources.append(source)
        return eo

    @staticmethod
    def _prioritize(eo: EndpointObs) -> None:
        reasons = []
        low = eo.path.lower()
        if any(h in low for h in SENSITIVE_PATH_HINTS):
            reasons.append("sensitive/resource-scoped path")
        if any(c in eo.path for c in _PARAMISH):
            reasons.append("object-id parameter (possible BOLA/IDOR)")
        if "admin" in low:
            reasons.append("administrative functionality (possible BFLA)")
        if eo.auth_observed == "public" and (any(c in eo.path for c in _PARAMISH)
                                             or any(h in low for h in SENSITIVE_PATH_HINTS)):
            reasons.append("sensitive endpoint reachable without observed auth")
        if eo.sensitive_fields:
            reasons.append(f"sensitive fields in response: {eo.sensitive_fields}")
        if any(m in ("POST", "PUT", "PATCH", "DELETE") for m in eo.methods):
            reasons.append("state-changing method referenced")
        eo.reasons = reasons
        eo.warrants_testing = bool(reasons)

"""Technology fingerprinting from real HTTP headers + HTML (no active probing)."""
from __future__ import annotations

import re

from .extract import meta_generator

_MARKERS = [
    ("react", re.compile(r"__REACT|react(?:-dom)?(?:\.production)?\.min\.js|data-reactroot", re.I)),
    ("vue", re.compile(r"__VUE__|vue(?:\.runtime)?(?:\.min)?\.js", re.I)),
    ("angular", re.compile(r"ng-version|angular(?:\.min)?\.js", re.I)),
    ("next.js", re.compile(r"__NEXT_DATA__|/_next/", re.I)),
    ("nuxt", re.compile(r"__NUXT__|/_nuxt/", re.I)),
    ("svelte", re.compile(r"svelte-\w+", re.I)),
]


def fingerprint(headers: dict, html: str | None) -> dict:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    tech: list[str] = []
    server = h.get("server")
    powered = h.get("x-powered-by")
    if server:
        tech.append(f"server:{server}")
    if powered:
        tech.append(f"x-powered-by:{powered}")
    for cookie in [h.get("set-cookie", "")]:
        low = cookie.lower()
        if "connect.sid" in low:
            tech.append("framework:express(session)")
        if "csrftoken" in low or "sessionid" in low:
            tech.append("framework:django")
        if "laravel_session" in low:
            tech.append("framework:laravel")
        if "jsessionid" in low:
            tech.append("framework:java-servlet")
    if html:
        for name, pat in _MARKERS:
            if pat.search(html):
                tech.append(f"frontend:{name}")
        gen = meta_generator(html)
        if gen:
            tech.append(f"generator:{gen}")
    # de-dupe, preserve order
    seen, out = set(), []
    for t in tech:
        if t not in seen:
            seen.add(t); out.append(t)
    return {"technologies": out, "server": server, "x_powered_by": powered}

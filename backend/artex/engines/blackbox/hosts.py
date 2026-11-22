"""Host discovery + relationship classification for black-box discovery.

Given a starting host, classify every referenced host's relationship (same host,
related subdomain of the same registrable domain, or third party) and a coarse
category (cdn/analytics/auth/api/font/social/unknown). This lets ARTEX report
*discovered* related hosts and classify them WITHOUT contacting them — the
authorization gate still decides what may actually be fetched.
"""
from __future__ import annotations

# A small set of multi-part public suffixes so registrable-domain comparison is
# correct for e.g. dovetail.co.za. Not exhaustive (no full PSL bundled); unknown
# multi-part suffixes fall back to the last two labels.
_MULTI_SUFFIXES = {
    "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.nz", "org.nz", "govt.nz", "co.jp", "or.jp", "ne.jp",
    "com.br", "net.br", "gov.br", "co.in", "net.in", "org.in",
    "com.mx", "com.sg", "com.hk", "com.tr", "co.il", "co.ke",
}

_CATEGORIES = {
    "cdn": ("cdn", "cloudflare", "cloudfront", "akamai", "jsdelivr", "unpkg",
            "gstatic", "bootstrapcdn", "fastly", "azureedge"),
    "fonts": ("fonts.googleapis", "fonts.gstatic", "use.typekit", "fontawesome"),
    "analytics": ("google-analytics", "googletagmanager", "segment", "hotjar",
                  "mixpanel", "amplitude", "mouseflow", "clarity.ms", "doubleclick"),
    "auth": ("auth0", "okta", "login.microsoftonline", "accounts.google",
             "cognito", "onelogin", "pingidentity", "clerk.", "firebaseauth"),
    "social": ("facebook", "twitter", "linkedin", "youtube", "instagram", "x.com"),
    "payments": ("stripe", "paypal", "braintree", "adyen", "payfast"),
    "maps": ("maps.googleapis", "mapbox", "openstreetmap"),
}


def registrable_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


def classify_relationship(host: str, start_host: str) -> str:
    host = (host or "").lower().strip(".")
    start_host = (start_host or "").lower().strip(".")
    if not host:
        return "unknown"
    if host == start_host:
        return "same_host"
    if registrable_domain(host) == registrable_domain(start_host):
        if host.endswith("." + start_host):
            return "subdomain"
        if start_host.endswith("." + host):
            return "parent_domain"
        return "sibling_subdomain"
    return "third_party"


def classify_category(host: str) -> str:
    low = (host or "").lower()
    for cat, markers in _CATEGORIES.items():
        if any(m in low for m in markers):
            return cat
    if low.startswith("api.") or ".api." in low or low.startswith("graphql."):
        return "api"
    if low.startswith(("cdn.", "static.", "assets.")):
        return "cdn"
    return "unknown"

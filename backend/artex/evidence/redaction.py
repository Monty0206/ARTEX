"""Deterministic redaction for evidence capture (Phase 5, Level 3).

Pure and deterministic: the same input always produces the same output. Masks
credentials, tokens, cookies, passwords and personal information before any
evidence is persisted. The raw material is hashed (`original_sha256`) for
integrity and then discarded — secrets are never written to disk or DB.
"""
from __future__ import annotations

import hashlib
import json
import re

MASK = "***REDACTED***"
MAX_BODY_BYTES = 2048

# Header names whose values are always masked.
HEADER_DENYLIST = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-amz-security-token",
    "www-authenticate", "x-csrf-token",
}

# JSON/form keys whose values are always masked (case-insensitive).
BODY_KEY_DENYLIST = {
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "authorization", "client_secret",
    "private_key", "ssn", "credit_card", "card_number", "cvv", "pin",
}

# Query parameters whose values are masked.
QUERY_KEY_DENYLIST = {"access_token", "token", "sig", "signature", "key", "api_key"}

# Value-level patterns.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")),
    ("bearer", re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"(?<!\d)\+\d{7,15}(?!\d)")),
    ("long_secret", re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
]


def _luhn_ok(digits: str) -> bool:
    ds = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(ds) <= 19:
        return False
    total, parity = 0, len(ds) % 2
    for i, d in enumerate(ds):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def redact_string(value: str, counter: dict | None = None) -> str:
    """Apply value-level pattern redaction to a free string."""
    if not isinstance(value, str) or not value:
        return value
    out = value
    for name, pat in _PATTERNS:
        def _sub(m, _name=name):
            matched = m.group(0)
            if _name == "card" and not _luhn_ok(matched):
                return matched  # not a valid PAN; leave as-is
            if counter is not None:
                counter[_name] = counter.get(_name, 0) + 1
            return MASK
        out = pat.sub(_sub, out)
    return out


def redact_headers(headers: dict, counter: dict | None = None) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        if k.lower() in HEADER_DENYLIST:
            if counter is not None:
                counter[f"header:{k.lower()}"] = counter.get(f"header:{k.lower()}", 0) + 1
            out[k] = MASK
        else:
            out[k] = redact_string(v, counter) if isinstance(v, str) else v
    return out


def redact_url(url: str, counter: dict | None = None) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_string(url, counter)
    if not parts.query:
        return redact_string(url, counter)
    pairs = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if k.lower() in QUERY_KEY_DENYLIST:
            if counter is not None:
                counter[f"query:{k.lower()}"] = counter.get(f"query:{k.lower()}", 0) + 1
            pairs.append((k, MASK))
        else:
            pairs.append((k, v))
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(pairs), parts.fragment))


def redact_body(body, counter: dict | None = None):
    """Redact a JSON-like structure (dict/list) by key, or a string by pattern."""
    if isinstance(body, dict):
        out = {}
        for k, v in body.items():
            if isinstance(k, str) and k.lower() in BODY_KEY_DENYLIST:
                if counter is not None:
                    counter[f"key:{k.lower()}"] = counter.get(f"key:{k.lower()}", 0) + 1
                out[k] = MASK
            else:
                out[k] = redact_body(v, counter)
        return out
    if isinstance(body, list):
        return [redact_body(v, counter) for v in body]
    if isinstance(body, str):
        return redact_string(body, counter)
    return body


def _sha(raw: str) -> str:
    return hashlib.sha256(raw.encode(errors="ignore")).hexdigest()


def capture_and_redact(request: dict, response: dict) -> dict:
    """Build a redacted http_exchange evidence payload.

    Input `request`/`response` may contain raw secrets; the returned payload is
    fully redacted. `original_sha256` is the integrity hash of the raw capture;
    the raw material is not retained anywhere.
    """
    raw = json.dumps({"request": request, "response": response},
                     sort_keys=True, default=str)
    original_sha256 = _sha(raw)
    counter: dict = {}

    def _redact_side(side: dict) -> dict:
        side = dict(side or {})
        out: dict = {}
        if "method" in side:
            out["method"] = side["method"]
        if "url" in side:
            out["url"] = redact_url(str(side["url"]), counter)
        if "status" in side:
            out["status"] = side["status"]
        if "headers" in side:
            out["headers"] = redact_headers(side.get("headers") or {}, counter)
        body = side.get("body")
        if body is not None:
            if isinstance(body, (dict, list)):
                out["body"] = redact_body(body, counter)
            elif isinstance(body, str):
                excerpt = body[:MAX_BODY_BYTES]
                out["body"] = redact_string(excerpt, counter)
                out["body_truncated"] = len(body) > MAX_BODY_BYTES
            else:
                # Binary / unknown: metadata only, never an excerpt.
                out["body_omitted"] = True
                out["content_type"] = side.get("content_type")
        return out

    request_out = _redact_side(request)
    response_out = _redact_side(response)
    redactions = [{"field": k, "count": v} for k, v in sorted(counter.items())]
    return {
        "request": request_out,
        "response": response_out,
        "redacted": True,
        "original_sha256": original_sha256,
        "redactions": redactions,
    }

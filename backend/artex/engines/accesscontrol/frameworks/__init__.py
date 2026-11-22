"""Framework-parser registry + multi-framework analyzer (Stage H).

Dispatches each source file to the parser that handles it. Reports honest
coverage: which languages were parsed (and how deeply) and which were only
detected (no parser yet) — never fabricating routes for unparsed languages.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import RouteModel
from .base import FrameworkParser  # noqa: F401
from .express_js import ExpressParser
from .golang import GoParser
from .python_parser import PythonParser

# Languages we can detect by extension but do not yet parse structurally.
DETECTION_ONLY = {".java": "java", ".php": "php", ".rb": "ruby", ".cs": "csharp"}


def default_parsers() -> list:
    return [PythonParser(), ExpressParser(), GoParser()]


@dataclass
class Coverage:
    parsed: dict = field(default_factory=dict)       # language -> {files, routes, depth}
    detected_unparsed: dict = field(default_factory=dict)  # language -> file count

    def as_dict(self) -> dict:
        return {"parsed": self.parsed, "detected_unparsed": self.detected_unparsed}


class MultiFrameworkAnalyzer:
    """Implements `analyze_tree(root) -> list[RouteModel]` (drop-in for the
    single-language analyzer) and additionally reports `last_coverage`."""

    def __init__(self, parsers=None):
        self.parsers = parsers or default_parsers()
        self.last_coverage = Coverage()

    def analyze_source(self, code: str, filename: str) -> list[RouteModel]:
        for p in self.parsers:
            try:
                if p.handles(filename, code):
                    return p.parse_source(code, filename)
            except Exception:  # noqa: BLE001 — a bad parse never crashes the scan
                continue
        return []

    def analyze_tree(self, root: str) -> list[RouteModel]:
        cov = Coverage()
        routes: list[RouteModel] = []
        for f in sorted(Path(root).rglob("*")):
            if not f.is_file():
                continue
            suffix = f.suffix.lower()
            if suffix in DETECTION_ONLY:
                lang = DETECTION_ONLY[suffix]
                cov.detected_unparsed[lang] = cov.detected_unparsed.get(lang, 0) + 1
                continue
            try:
                code = f.read_text()
            except (OSError, UnicodeDecodeError):
                continue
            file_routes = self.analyze_source(code, str(f))
            if file_routes:
                lang = file_routes[0].language
                depth = file_routes[0].analysis_depth
                entry = cov.parsed.setdefault(lang, {"files": 0, "routes": 0, "depth": depth})
                entry["files"] += 1
                entry["routes"] += len(file_routes)
                routes.extend(file_routes)
        self.last_coverage = cov
        return routes

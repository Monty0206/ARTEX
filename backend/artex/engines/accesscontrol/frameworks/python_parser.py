"""Python parser wrapper (Stage H) — reuses the existing FastAPI/Flask AST
analyzer and tags each route with framework/language/depth."""
from __future__ import annotations

from ..models import RouteModel
from ..static_analyzer import FastAPIPythonAnalyzer


class PythonParser:
    language = "python"
    frameworks = ("fastapi", "flask")

    def __init__(self):
        self._ast = FastAPIPythonAnalyzer()

    def handles(self, filename: str, code: str) -> bool:
        if not filename.endswith(".py"):
            return False
        return ("@router." in code or "@app." in code or "APIRouter" in code
                or "FastAPI(" in code or "Flask(" in code or ".route(" in code)

    def parse_source(self, code: str, filename: str) -> list[RouteModel]:
        routes = self._ast.analyze_source(code, filename)
        for r in routes:
            r.language = "python"
            r.analysis_depth = "ast"
            if r.framework == "unknown":
                r.framework = "flask" if ".route(" in code and "APIRouter" not in code else "fastapi"
        return routes

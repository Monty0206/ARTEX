"""Phase 7 Stage H — multi-framework parser tests (Express, Go, Python, coverage).

Fixtures only; these prove the PARSERS work, not any real-world vulnerability.
"""
from __future__ import annotations

import pytest

from artex.engines.accesscontrol.engine import AccessControlEngine
from artex.engines.accesscontrol.frameworks import MultiFrameworkAnalyzer
from artex.engines.accesscontrol.frameworks.express_js import ExpressParser
from artex.engines.accesscontrol.frameworks.golang import GoParser

EXPRESS = """\
const express = require('express');
const router = express.Router();
const { requireAuth, requireAdmin } = require('./mw');

router.get('/orders/:orderId', requireAuth, (req, res) => {
  const order = db.findById(req.params.orderId);
  res.json(order);
});

router.get('/admin/users', requireAuth, (req, res) => {
  res.json(db.query('users'));
});

router.post('/profile', (req, res) => {
  res.json(new User(req.body));
});

router.get('/public/health', (req, res) => res.json({ ok: true }));
"""

GO = """\
package main
import "net/http"

func main() {
    mux := http.NewServeMux()
    mux.HandleFunc("/orders/", getOrder)
    r.Get("/admin/stats", adminStats)
}
"""


def test_express_parser_extracts_routes_with_structure():
    routes = ExpressParser().parse_source(EXPRESS, "/app/routes.js")
    by_path = {r.path: r for r in routes}
    assert set(by_path) == {"/orders/:orderId", "/admin/users", "/profile", "/public/health"}

    orders = by_path["/orders/:orderId"]
    assert orders.method == "GET" and orders.framework == "express"
    assert orders.language == "javascript" and orders.analysis_depth == "structural"
    assert orders.line > 0 and orders.auth_detectable is True
    assert "requireAuth" in orders.auth_deps        # middleware parsed from call args
    assert orders.path_params == ["orderId"]

    assert by_path["/profile"].method == "POST" and by_path["/profile"].auth_deps == []


def test_express_findings_via_engine():
    eng = AccessControlEngine(analyzer=MultiFrameworkAnalyzer())
    import tempfile, os
    d = tempfile.mkdtemp()
    open(os.path.join(d, "routes.js"), "w").write(EXPRESS)
    routes, findings = eng.analyze_source_tree(d)
    pairs = {(f.weakness, f.endpoint) for f in findings}
    assert ("bfla", "/admin/users") in pairs                 # admin route, generic auth only
    assert ("unauthorized_write", "/profile") in pairs       # POST, no middleware
    assert ("bola", "/orders/:orderId") in pairs             # id fetch, no ownership
    # every route tagged with real framework/language
    assert all(r.framework == "express" and r.analysis_depth == "structural" for r in routes)


def test_go_parser_is_conservative_about_auth():
    routes = GoParser().parse_source(GO, "/svc/main.go")
    paths = {r.path for r in routes}
    assert "/orders/" in paths and "/admin/stats" in paths
    assert all(r.language == "go" and r.auth_detectable is False for r in routes)

    eng = AccessControlEngine(analyzer=MultiFrameworkAnalyzer())
    import tempfile, os
    d = tempfile.mkdtemp()
    open(os.path.join(d, "main.go"), "w").write(GO)
    _, findings = eng.analyze_source_tree(d)
    # Go routes must NOT be flagged as missing-auth (parser can't resolve middleware)
    assert not any(f.weakness in ("missing_authentication", "unauthorized_write")
                   for f in findings)
    # they are reported honestly as inconclusive/undetermined instead
    assert any(f.weakness == "undetermined_auth" and f.ac_class == "inconclusive"
               for f in findings)


def test_coverage_reports_parsed_and_detected_unparsed(tmp_path):
    (tmp_path / "routes.js").write_text(EXPRESS)
    (tmp_path / "main.go").write_text(GO)
    (tmp_path / "App.java").write_text("class App { @GetMapping(\"/x\") void x(){} }")
    (tmp_path / "index.php").write_text("<?php Route::get('/y', 'C@m'); ?>")
    analyzer = MultiFrameworkAnalyzer()
    analyzer.analyze_tree(str(tmp_path))
    cov = analyzer.last_coverage.as_dict()
    assert "javascript" in cov["parsed"] and "go" in cov["parsed"]
    # Java/PHP are detected but NOT fabricated into routes
    assert cov["detected_unparsed"].get("java") == 1
    assert cov["detected_unparsed"].get("php") == 1


def test_python_still_parsed_by_multi_analyzer(tmp_path):
    (tmp_path / "api.py").write_text(
        "from fastapi import APIRouter, Depends\n"
        "router = APIRouter()\n"
        "@router.post('/x')\n"
        "def x(data: dict):\n    return User(**data)\n")
    routes = MultiFrameworkAnalyzer().analyze_tree(str(tmp_path))
    assert routes and routes[0].language == "python" and routes[0].analysis_depth == "ast"

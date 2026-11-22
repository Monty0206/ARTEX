"""Black-box discovery report — explains what was observed vs inferred and where
deeper, operator-approved authorization testing is warranted. Never labels a
finding confirmed-vulnerable (that needs correlated runtime validation)."""
from __future__ import annotations

import datetime as dt

from .engine import BlackBoxResult
from .graph import DIRECTLY_OBSERVED, INFERRED


def build_report(result: BlackBoxResult) -> dict:
    eps = result.endpoints
    observed = [e for e in eps if e.provenance == DIRECTLY_OBSERVED]
    inferred = [e for e in eps if e.provenance == INFERRED]
    warrants = [e for e in eps if e.warrants_testing]
    protected = [e for e in eps if e.auth_observed == "protected"]
    public_sensitive = [e for e in eps if e.auth_observed == "public" and e.sensitive_fields]

    return {
        "base_url": result.base_url,
        "origin": result.origin,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": {
            "pages_crawled": len(result.pages),
            "js_bundles": len(result.bundles),
            "endpoints_total": len(eps),
            "endpoints_directly_observed": len(observed),
            "endpoints_inferred_only": len(inferred),
            "endpoints_warranting_testing": len(warrants),
            "protected_endpoints": len(protected),
            "public_with_sensitive_fields": len(public_sensitive),
            "openapi": bool(result.openapi),
            "graphql": bool(result.graphql),
            "technologies": result.fingerprint.get("technologies", []),
            "graph_provenance": result.graph.get("provenance_counts", {}),
            "refused_destinations": len(result.refused),
            "related_hosts_discovered": len(result.discovered_hosts),
            "related_hosts_contacted": sum(1 for d in result.discovered_hosts if d.contacted),
            "related_hosts_requiring_authorization": sum(
                1 for d in result.discovered_hosts if d.requires_authorization),
            "third_party_hosts": sum(1 for d in result.discovered_hosts
                                     if d.relationship == "third_party"),
        },
        "what_arttex_discovered": {
            "pages": result.pages,
            "bundles": result.bundles,
            "frontend_routes": result.frontend_routes,
            "openapi": result.openapi,
            "graphql": result.graphql,
            "authentication_observed": result.auth_flow,
            "fingerprint": result.fingerprint,
        },
        "discovered_hosts": [
            {"host": d.host, "relationship": d.relationship, "category": d.category,
             "in_scope": d.in_scope, "contacted": d.contacted, "confirmed": d.confirmed,
             "requires_authorization": d.requires_authorization,
             "reference_count": d.reference_count, "sample_urls": d.sample_urls}
            for d in result.discovered_hosts
        ],
        "hosts_requiring_authorization": [
            d.host for d in result.discovered_hosts if d.requires_authorization
        ],
        "endpoints": [
            {"path": e.path, "methods": e.methods, "status": e.status,
             "auth_observed": e.auth_observed, "provenance": e.provenance,
             "sources": e.sources, "params": e.params,
             "sensitive_fields": e.sensitive_fields, "warrants_testing": e.warrants_testing,
             "reasons": e.reasons, "evidence_sha256": e.evidence_sha256, "notes": e.notes}
            for e in eps
        ],
        "warrants_investigation": [
            {"path": e.path, "auth_observed": e.auth_observed, "reasons": e.reasons}
            for e in warrants
        ],
        "application_graph": result.graph,
        "refused_out_of_scope": result.refused,
        "notice": (
            "Black-box observations of an externally visible application. Findings "
            "marked origin='fixture' are from a local test server and are NOT real-"
            "world results. Nothing here is a confirmed vulnerability: endpoints that "
            "'warrant testing' require operator-approved authorization validation with "
            "approved test identities before any conclusion. Private backend "
            "implementation is not claimed from external behaviour alone."
        ),
        "not_verified": (
            "No endpoint access-control weakness is confirmed in this report. "
            "Confirmation requires correlated runtime validation (Phase 6) under "
            "explicit operator approval."
        ),
    }

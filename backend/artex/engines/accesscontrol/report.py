"""Company demonstration report — structured JSON + sanitized self-contained HTML.

Reads persisted access-control findings/evidence and assembles a report suitable
for technical and management audiences. All content is already redacted/synthetic;
HTML is escaped to prevent injection from code snippets.
"""
from __future__ import annotations

import datetime as dt
import html

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import Finding

_VULN_CLASSES = {"source_weakness", "runtime_confirmed", "potential"}


def _ev(f: Finding, kind: str) -> dict | None:
    for e in f.evidence:
        if e.kind == kind:
            return {"summary": e.summary, "data": e.data, "sha256": e.sha256,
                    "created_at": e.created_at.isoformat() if e.created_at else None}
    return None


def _all_ev(f: Finding, kind: str) -> list[dict]:
    return [{"summary": e.summary, "data": e.data, "sha256": e.sha256,
             "created_at": e.created_at.isoformat() if e.created_at else None}
            for e in f.evidence if e.kind == kind]


def build_report(session: Session, assessment_id: str) -> dict:
    rows = session.execute(
        select(Finding).where(Finding.assessment_id == assessment_id,
                              Finding.engine == "access_control")
    ).scalars().all()

    findings = []
    for f in rows:
        src = _ev(f, "source_evidence") or {}
        ac_class = (src.get("data") or {}).get("ac_class", "unknown")
        # A runtime-confirmed finding (confidence upgraded to 'verified') is
        # reported as runtime_confirmed regardless of the original source class.
        if f.confidence.value == "verified" and ac_class != "protected":
            ac_class = "runtime_confirmed"
        findings.append({
            "id": f.id, "title": f.title, "endpoint": f.scope_ref,
            "severity": f.severity.value, "confidence": f.confidence.value,
            "ac_class": ac_class,
            "required_privilege": (src.get("data") or {}).get("required_privilege"),
            "actual_behaviour": f.description,
            "auth_missing": (src.get("data") or {}).get("auth_missing"),
            "authz_insufficient": (src.get("data") or {}).get("authz_insufficient"),
            "exposed": (src.get("data") or {}).get("exposed"),
            "source_evidence": (src.get("data") or {}).get("source_evidence", []),
            "exposure_path": (_ev(f, "exposure_path") or {}).get("data"),
            "explanation": (_ev(f, "ac_explanation") or {}).get("data"),
            "runtime_evidence": _all_ev(f, "http_exchange"),
            "remediation": f.remediation,
            "regression_test": (_ev(f, "regression_test") or {}).get("data", {}).get("test"),
            "integrity_hashes": [e.get("sha256") for e in
                                 ([src] + _all_ev(f, "http_exchange")) if e and e.get("sha256")],
        })

    vulns = [x for x in findings if x["ac_class"] in _VULN_CLASSES]
    by_sev: dict = {}
    for x in vulns:
        by_sev[x["severity"]] = by_sev.get(x["severity"], 0) + 1
    return {
        "assessment_id": assessment_id,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(findings),
            "vulnerabilities": len(vulns),
            "protected_endpoints": sum(1 for x in findings if x["ac_class"] == "protected"),
            "runtime_confirmed": sum(1 for x in findings if x["ac_class"] == "runtime_confirmed"),
            "by_severity": by_sev,
        },
        "findings": findings,
        "notice": "Evidence is sanitized/redacted and derived from synthetic test "
                  "data in isolated non-production environments. No real customer "
                  "data was accessed or modified.",
    }


_SEV_COLOR = {"critical": "#b1121a", "high": "#d2601a", "medium": "#b7950b",
              "low": "#1f7a4d", "info": "#3b5ba5"}


def render_html(report: dict) -> str:
    def esc(x) -> str:
        return html.escape(str(x))

    def path_chain(ep) -> str:
        if not ep:
            return ""
        parts = []
        for n in ep.get("nodes", []):
            ok = n.get("present")
            mark = "✔" if ok else "✘ MISSING"
            cls = "ok" if ok else "bad"
            parts.append(f'<span class="node {cls}">{esc(n.get("kind"))}: {esc(n.get("label"))} {mark}</span>')
        chain = '<span class="arrow">→</span>'.join(parts)
        return f'<div class="path">{chain}</div><p class="muted">{esc(ep.get("explanation",""))}</p>'

    rows = []
    for f in report["findings"]:
        if f["ac_class"] == "protected":
            continue
        color = _SEV_COLOR.get(f["severity"], "#444")
        expl = f.get("explanation") or {}
        expl_html = "".join(
            f"<li><b>{esc(k.split('_',1)[1].replace('_',' '))}:</b> {esc(v)}</li>"
            for k, v in expl.items())
        src = "".join(
            f'<li><code>{esc(s.get("file"))}:{esc(s.get("line"))}</code> — '
            f'<code>{esc(s.get("snippet"))}</code></li>' for s in f.get("source_evidence", []))
        runtime = ""
        for r in f.get("runtime_evidence", []):
            d = r.get("data", {})
            runtime += (f'<div class="rt"><b>{esc(r.get("summary"))}</b>'
                        f'<pre>{esc(_compact(d))}</pre>'
                        f'<span class="muted">integrity: {esc(r.get("sha256",""))[:16]}…</span></div>')
        reg = f.get("regression_test")
        rows.append(f"""
        <section class="finding">
          <h3><span class="sev" style="background:{color}">{esc(f['severity'].upper())}</span>
              {esc(f['title'])}
              <span class="tag">{esc(f['ac_class'])}</span></h3>
          <table class="meta">
            <tr><th>Endpoint</th><td>{esc(f['endpoint'])}</td>
                <th>Required privilege</th><td>{esc(f['required_privilege'])}</td></tr>
            <tr><th>Auth missing</th><td>{esc(f['auth_missing'])}</td>
                <th>Authz insufficient</th><td>{esc(f['authz_insufficient'])}</td></tr>
            <tr><th>Actual behaviour</th><td colspan="3">{esc(f['actual_behaviour'])}</td></tr>
            <tr><th>Exposed</th><td colspan="3">{esc(f['exposed'])}</td></tr>
          </table>
          <h4>Exposure path</h4>{path_chain(f.get('exposure_path'))}
          <h4>Source evidence</h4><ul class="src">{src or '<li>n/a</li>'}</ul>
          <h4>How access occurs</h4><ol class="expl">{expl_html}</ol>
          {'<h4>Runtime verification (sanitized)</h4>'+runtime if runtime else ''}
          <h4>Remediation</h4><p>{esc(f['remediation'])}</p>
          {'<h4>Regression test</h4><pre>'+esc(reg)+'</pre>' if reg else ''}
        </section>""")

    s = report["summary"]
    sev_bits = " · ".join(f"{k}: {v}" for k, v in s.get("by_severity", {}).items()) or "none"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARTEX Access-Control Exposure Report</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; margin: 0; padding: 24px;
         max-width: 980px; margin-inline:auto; background:#fff; color:#15181d; }}
  @media (prefers-color-scheme: dark) {{ body {{ background:#0f1216; color:#e6e8eb; }}
    .finding,.banner {{ background:#171b21 !important; border-color:#2a2f37 !important; }}
    code,pre {{ background:#0b0e12 !important; }} th {{ color:#9aa4b2; }} }}
  h1 {{ font-size: 1.5rem; margin:0 0 4px; }} h3 {{ margin:0 0 8px; font-size:1.05rem; }}
  .banner {{ background:#f5f7fa; border:1px solid #e3e8ef; border-radius:10px; padding:14px 16px; margin:12px 0 20px; }}
  .finding {{ background:#fafbfc; border:1px solid #e3e8ef; border-radius:10px; padding:16px; margin:14px 0; }}
  .sev {{ color:#fff; border-radius:5px; padding:1px 7px; font-size:.72rem; margin-right:6px; }}
  .tag {{ font-size:.72rem; background:#e3e8ef; color:#333; border-radius:5px; padding:1px 7px; margin-left:6px; }}
  table.meta {{ width:100%; border-collapse:collapse; margin:6px 0; }}
  table.meta th {{ text-align:left; width:140px; color:#5b6472; font-weight:600; vertical-align:top; padding:3px 8px 3px 0; }}
  table.meta td {{ padding:3px 10px 3px 0; }}
  code,pre {{ background:#f0f2f5; border-radius:5px; padding:1px 5px; font-size:.86rem; }}
  pre {{ padding:10px; overflow:auto; white-space:pre-wrap; }}
  .path {{ display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin:6px 0; }}
  .node {{ border:1px solid #cdd5df; border-radius:6px; padding:2px 8px; font-size:.8rem; }}
  .node.bad {{ border-color:#d2601a; color:#b1121a; font-weight:600; }}
  .arrow {{ color:#8a93a2; }} .muted {{ color:#6b7483; font-size:.85rem; }}
  ol.expl li, ul.src li {{ margin:2px 0; }}
</style></head><body>
  <h1>Access-Control Exposure Report</h1>
  <div class="muted">Assessment {esc(report['assessment_id'])} · generated {esc(report['generated_at'])}</div>
  <div class="banner">
    <b>Summary:</b> {esc(s['vulnerabilities'])} potential/confirmed exposure(s)
    ({esc(s['runtime_confirmed'])} runtime-confirmed), {esc(s['protected_endpoints'])} protected endpoint(s).
    Severity — {esc(sev_bits)}.<br>
    <span class="muted">{esc(report['notice'])}</span>
  </div>
  {''.join(rows) or '<p>No access-control weaknesses found.</p>'}
</body></html>"""


def _compact(d: dict) -> str:
    import json
    try:
        return json.dumps(d, indent=2, default=str)[:1500]
    except Exception:  # noqa: BLE001
        return str(d)[:1500]

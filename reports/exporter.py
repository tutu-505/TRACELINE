"""Self-contained printable HTML and JSON forensic report exporter."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from core.custody import (
    append_audit_entry,
    verify_audit_chain,
    verify_evidence_integrity,
)
from core.database import CaseDatabase, utc_now_iso

REPORT_CSS_PATH = (
    Path(__file__).resolve().parent.parent / "web" / "static" / "css" / "report.css"
)


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def export_json_report(
    db: CaseDatabase,
    case_id: int,
    record_audit: bool = True,
) -> dict[str, Any]:
    """Assemble the complete case forensic bundle as a JSON-serializable dict."""
    case = db.get_case(case_id=case_id)
    if case is None:
        raise ValueError(f"Case id={case_id} not found")

    generated_at = utc_now_iso()
    overview = db.get_overview_stats(case_id)
    custody = verify_evidence_integrity(db, case_id, record_audit=False)
    detections = db.get_detections(case_id)
    bookmarks = db.get_bookmarks(case_id)

    if record_audit:
        append_audit_entry(
            db,
            case_id=case_id,
            action="REPORT_EXPORTED",
            details={"case_number": case.case_number, "generated_at": generated_at},
        )

    audit_chain = verify_audit_chain(db)
    audit_trail = [entry.to_dict() for entry in db.get_audit_trail(case_id)]

    return {
        "tool": "TRACELINE Forensic Triage & Unified Timeline Engine",
        "generated_at": generated_at,
        "case": case.to_dict(),
        "overview": overview,
        "custody": custody,
        "audit_chain": audit_chain,
        "detections": detections,
        "bookmarks": bookmarks,
        "audit_trail": audit_trail,
    }


def export_html_report(
    db: CaseDatabase,
    case_id: int,
    embed_css: bool = True,
    record_audit: bool = True,
) -> str:
    """
    Generate a print-ready, HTML-escaped forensic report.

    When embed_css=False (used when served under strict CSP 'style-src self'),
    links '/css/report.css' with zero inline CSS and zero inline JS.
    """
    bundle = export_json_report(db, case_id, record_audit=record_audit)
    case = bundle["case"]
    overview = bundle["overview"]
    custody_files = bundle["custody"]["files"]
    custody_summary = bundle["custody"]["summary"]
    audit_chain = bundle["audit_chain"]
    detections = bundle["detections"]
    bookmarks = bundle["bookmarks"]
    audit_trail = bundle["audit_trail"]

    if embed_css and REPORT_CSS_PATH.is_file():
        css_text = REPORT_CSS_PATH.read_text(encoding="utf-8")
        style_block = f"<style>\n{css_text}\n</style>"
    else:
        style_block = '<link rel="stylesheet" href="/css/report.css">'

    def _sev_class(sev: str) -> str:
        s = sev.upper()
        if s in {"CRITICAL", "MODIFIED", "MISSING", "TAMPERED"}:
            return "badge-critical"
        if s == "HIGH":
            return "badge-high"
        if s == "MEDIUM":
            return "badge-medium"
        if s in {"LOW", "VERIFIED", "VALID"}:
            return "badge-verified"
        return "badge-info"

    # Evidence rows
    ev_rows_html = []
    for f in custody_files:
        status = str(f["integrity_status"])
        ev_rows_html.append(
            "<tr>"
            f"<td class=\"mono\">{_esc(f['filename'])}</td>"
            f"<td class=\"mono\">{_esc(f['parser_used'])}</td>"
            f"<td class=\"mono num\">{_esc(f['file_size'])} B</td>"
            f"<td class=\"mono num\">{_esc(f['event_count'])}</td>"
            f"<td class=\"mono hash\">{_esc(f['sha256_hash'])}</td>"
            f"<td><span class=\"badge {_sev_class(status)}\">{_esc(status)}</span></td>"
            f"<td class=\"mono\">{_esc(f['ingested_at'])}</td>"
            "</tr>"
        )

    # Detection blocks
    det_blocks_html = []
    for det in detections:
        matched_rows = []
        for mev in det.get("matched_events", []):
            matched_rows.append(
                "<tr>"
                f"<td class=\"mono\">{_esc(mev['timestamp_utc'])}</td>"
                f"<td class=\"mono\">{_esc(mev['source_type'])}</td>"
                f"<td class=\"mono\">{_esc(mev['actor'])}</td>"
                f"<td class=\"mono\">{_esc(mev['action'])}</td>"
                f"<td class=\"mono wrap\">{_esc(mev['target'])}</td>"
                "</tr>"
            )
        det_blocks_html.append(
            "<div class=\"card detection-card\">"
            "<div class=\"card-head\">"
            f"<span class=\"badge {_sev_class(det['severity'])}\">{_esc(det['severity'])}</span>"
            f"<span class=\"mono tag\">{_esc(det['rule_id'])}</span>"
            f"<strong>{_esc(det['rule_name'])}</strong>"
            f"<span class=\"mono mitre\">{_esc(det['mitre_id'])} &middot; {_esc(det['mitre_tactic'])}</span>"
            "</div>"
            f"<p class=\"desc\">{_esc(det['description'])}</p>"
            f"<div class=\"meta mono\">Window: {_esc(det['window_start'])} &rarr; {_esc(det['window_end'])} | Linked Events: {len(det.get('matched_events', []))}</div>"
            "<table><thead><tr><th>UTC Timestamp</th><th>Source</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>"
            f"<tbody>{''.join(matched_rows)}</tbody></table>"
            "</div>"
        )
    if not det_blocks_html:
        det_blocks_html.append('<p class="muted">No correlated detections recorded.</p>')

    # Bookmarks
    bm_rows_html = []
    for bm in bookmarks:
        bm_rows_html.append(
            "<tr>"
            f"<td class=\"mono\">{_esc(bm['timestamp_utc'])}</td>"
            f"<td><span class=\"badge badge-info\">{_esc(bm['tag'])}</span></td>"
            f"<td class=\"mono\">{_esc(bm['source_type'])}</td>"
            f"<td class=\"mono\">{_esc(bm['actor'])}</td>"
            f"<td class=\"mono wrap\">{_esc(bm['target'])}</td>"
            f"<td class=\"wrap\">{_esc(bm['analyst_note'])}</td>"
            "</tr>"
        )
    if not bm_rows_html:
        bm_rows_html.append('<tr><td colspan="6" class="muted">No analyst bookmarks recorded.</td></tr>')

    # Audit trail
    audit_rows_html = []
    for a in audit_trail:
        audit_rows_html.append(
            "<tr>"
            f"<td class=\"mono num\">{_esc(a['id'])}</td>"
            f"<td class=\"mono\">{_esc(a['timestamp_utc'])}</td>"
            f"<td class=\"mono\">{_esc(a['action'])}</td>"
            f"<td class=\"mono wrap\">{_esc(a['details'])}</td>"
            f"<td class=\"mono hash\">{_esc(a['prev_hash'][:16])}...</td>"
            f"<td class=\"mono hash\">{_esc(a['entry_hash'][:16])}...</td>"
            "</tr>"
        )

    chain_status = "VERIFIED" if audit_chain["valid"] else "TAMPERED"
    chain_cls = "badge-verified" if audit_chain["valid"] else "badge-critical"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TRACELINE Forensic Report - {_esc(case['case_number'])}</title>
{style_block}
</head>
<body>
<main class="report-shell">
  <header class="report-header">
    <div>
      <div class="eyebrow mono">TRACELINE DFIR TRIAGE &amp; UNIFIED TIMELINE ENGINE</div>
      <h1>Forensic Case Report: {_esc(case['case_number'])} &mdash; {_esc(case['title'])}</h1>
      <p class="meta mono">Investigator: {_esc(case['investigator'])} | Generated: {_esc(bundle['generated_at'])}</p>
    </div>
    <div class="header-badges">
      <span class="badge {_sev_class(custody_summary['overall_status'])}">EVIDENCE: {_esc(custody_summary['overall_status'])}</span>
      <span class="badge {chain_cls}">AUDIT CHAIN: {chain_status}</span>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Total Events</div><div class="kpi-val mono num">{_esc(overview['total_events'])}</div></div>
    <div class="kpi"><div class="kpi-label">Signal Events</div><div class="kpi-val mono num">{_esc(overview['signal_events'])}</div></div>
    <div class="kpi"><div class="kpi-label">Noise Filtered</div><div class="kpi-val mono num">{_esc(overview['noise_events'])} ({_esc(overview['noise_reduction_pct'])}%)</div></div>
    <div class="kpi"><div class="kpi-label">MITRE Detections</div><div class="kpi-val mono num">{_esc(overview['detection_count'])}</div></div>
    <div class="kpi"><div class="kpi-label">Bookmarks</div><div class="kpi-val mono num">{_esc(overview['bookmark_count'])}</div></div>
  </section>

  <section class="section">
    <h2>1. Chain of Custody &amp; Evidence Integrity</h2>
    <table>
      <thead>
        <tr>
          <th>Filename</th><th>Parser</th><th>Size</th><th>Events</th><th>SHA-256 Hash</th><th>Status</th><th>Ingested (UTC)</th>
        </tr>
      </thead>
      <tbody>{''.join(ev_rows_html)}</tbody>
    </table>
  </section>

  <section class="section">
    <h2>2. Correlated Attack Chains (MITRE ATT&amp;CK)</h2>
    {''.join(det_blocks_html)}
  </section>

  <section class="section">
    <h2>3. Bookmarked Evidence &amp; Analyst Notes</h2>
    <table>
      <thead>
        <tr><th>UTC Timestamp</th><th>Tag</th><th>Source</th><th>Actor</th><th>Target</th><th>Analyst Note</th></tr>
      </thead>
      <tbody>{''.join(bm_rows_html)}</tbody>
    </table>
  </section>

  <section class="section">
    <h2>4. Tamper-Evident Hash-Chained Audit Trail</h2>
    <p class="meta mono">Chain Verification: {chain_status} | Verified Entries: {_esc(audit_chain['verified_entries'])}/{_esc(audit_chain['total_entries'])} | Head Hash: {_esc(audit_chain['head_hash'])}</p>
    <table>
      <thead>
        <tr><th>ID</th><th>Timestamp (UTC)</th><th>Action</th><th>Details</th><th>Prev Hash</th><th>Entry Hash</th></tr>
      </thead>
      <tbody>{''.join(audit_rows_html)}</tbody>
    </table>
  </section>
</main>
</body>
</html>
"""

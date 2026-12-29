"""
Consolidated report generation for URL scans.

Produces self-contained JSON, HTML and PDF artifacts for a scan and stores them
through the artifact storage layer, recording a ``GeneratedReport`` row for
each. Every report contains the full evidence trail: scan metadata, tool
execution summary, severity distribution, individual vulnerabilities with
evidence, remediation guidance, references, and scope/limitation notes.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..models import ScannedURL, URLScan, ScanToolResult, ScanVulnerability, GeneratedReport
from . import storage
from .risk_scoring import grade_label

_SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

_SCOPE_NOTES = (
    "Only domains for which the requester holds explicit written authorization "
    "may be actively scanned. Passive checks (HTTP analysis, TLS, DNS, reputation) "
    "are non-intrusive. Active checks (Nuclei, ZAP, Nikto, Wapiti, Nmap) require an "
    "authorization acknowledgement and configured scope. No destructive, "
    "denial-of-service or brute-force tests are ever performed."
)


def build_report_context(db: Session, scan: URLScan) -> Dict[str, Any]:
    """Assemble the full report payload for a scan."""
    url: Optional[ScannedURL] = db.query(ScannedURL).filter(ScannedURL.id == scan.url_id).first()
    tool_results = (
        db.query(ScanToolResult).filter(ScanToolResult.scan_id == scan.id)
        .order_by(ScanToolResult.tool_name.asc()).all()
    )
    vulns = (
        db.query(ScanVulnerability).filter(ScanVulnerability.scan_id == scan.id)
        .order_by(ScanVulnerability.risk_score.desc(), ScanVulnerability.id.asc()).all()
    )

    findings = [_vuln_to_dict(v) for v in vulns]
    tools = [
        {
            "tool_name": t.tool_name,
            "tool_version": t.tool_version,
            "execution_status": t.execution_status,
            "execution_time": round(t.execution_time or 0.0, 2),
            "error_message": t.error_message,
            "raw_output_location": t.raw_output_location,
        }
        for t in tool_results
    ]

    return {
        "scan_id": scan.id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "url": {
            "id": url.id if url else None,
            "original_url": url.original_url if url else None,
            "normalized_url": url.normalized_url if url else None,
            "domain": url.domain if url else None,
            "ip_address": url.ip_address if url else None,
        },
        "scan": {
            "scan_type": scan.scan_type,
            "status": scan.scan_status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "execution_duration": round(scan.execution_duration or 0.0, 2),
            "authorized": scan.authorized,
            "scope_notes": scan.scope_notes,
        },
        "summary": {
            "overall_risk_score": scan.overall_risk_score,
            "security_grade": scan.security_grade,
            "grade_label": grade_label(scan.security_grade),
            "total_findings": scan.total_findings,
            "severity_distribution": {
                "Critical": scan.critical_count,
                "High": scan.high_count,
                "Medium": scan.medium_count,
                "Low": scan.low_count,
                "Informational": scan.informational_count,
            },
        },
        "tools": tools,
        "tools_executed": scan.tools_executed or [],
        "tools_failed": scan.tools_failed or [],
        "tools_unavailable": scan.tools_unavailable or [],
        "vulnerabilities": findings,
        "limitations_and_scope": _SCOPE_NOTES,
    }


def _vuln_to_dict(v: ScanVulnerability) -> Dict[str, Any]:
    return {
        "id": v.id,
        "title": v.title,
        "description": v.description,
        "severity": v.severity,
        "confidence": v.confidence,
        "category": v.category,
        "cve_id": v.cve_id,
        "cwe_id": v.cwe_id,
        "cvss_score": v.cvss_score,
        "affected_endpoint": v.affected_endpoint,
        "evidence": v.evidence or {},
        "remediation": v.remediation,
        "references": v.reference_links or [],
        "discovered_by": v.discovered_by,
        "risk_score": v.risk_score,
        "discovered_at": v.discovered_at.isoformat() if v.discovered_at else None,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Renderers
# ─────────────────────────────────────────────────────────────────────────────

def _render_html(ctx: Dict[str, Any]) -> str:
    dist = ctx["summary"]["severity_distribution"]
    sev_rows = "".join(
        f"<tr><td class='sev-{s.lower()}'>{s}</td><td>{dist.get(s, 0)}</td></tr>"
        for s in _SEVERITY_ORDER
    )
    tool_rows = "".join(
        f"<tr><td>{html.escape(t['tool_name'])}</td><td>{html.escape(t['execution_status'])}</td>"
        f"<td>{t['execution_time']}s</td><td>{html.escape(t['error_message'] or '')}</td></tr>"
        for t in ctx["tools"]
    )

    vuln_blocks: List[str] = []
    for i, v in enumerate(ctx["vulnerabilities"], 1):
        refs = "".join(f"<li>{html.escape(str(r))}</li>" for r in v.get("references") or [])
        evidence = html.escape(json.dumps(v.get("evidence") or {}, indent=2))
        vuln_blocks.append(f"""
        <section class="vuln">
          <h3><span class="sev-{v['severity'].lower()}">{html.escape(v['severity'])}</span> {i}. {html.escape(v['title'])}</h3>
          <p><strong>Category:</strong> {html.escape(v['category'])} &nbsp; 
             <strong>Confidence:</strong> {html.escape(v['confidence'])} &nbsp;
             <strong>Discovered by:</strong> {html.escape(v['discovered_by'])}</p>
          <p>{html.escape(v['description'])}</p>
          <p><strong>Affected endpoint:</strong> {html.escape(str(v.get('affected_endpoint') or 'n/a'))}</p>
          {f"<p><strong>CVE:</strong> {html.escape(str(v.get('cve_id') or ''))} &nbsp; <strong>CWE:</strong> {html.escape(str(v.get('cwe_id') or ''))}</p>" if v.get('cve_id') or v.get('cwe_id') else ''}
          <p><strong>Evidence:</strong></p><pre>{evidence}</pre>
          <p><strong>Remediation:</strong> {html.escape(str(v.get('remediation') or 'No specific remediation provided.'))}</p>
          {f"<p><strong>References:</strong></p><ul>{refs}</ul>" if refs else ''}
        </section>""")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Security Report — {html.escape(str(ctx['url']['normalized_url']))}</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0f0d;color:#d7e0d9;margin:0;padding:32px;line-height:1.5}}
 .wrap{{max-width:960px;margin:0 auto}}
 h1{{color:#7ee2a8;font-size:24px;margin:0 0 4px}}
 h2{{color:#9be7c4;border-bottom:1px solid #1f2a24;padding-bottom:6px;margin-top:32px}}
 h3{{color:#e6efea;font-size:15px}}
 .meta{{color:#8aa094;font-size:13px}}
 .card{{background:#111815;border:1px solid #1c2a22;border-radius:10px;padding:16px 20px;margin:16px 0}}
 table{{width:100%;border-collapse:collapse;font-size:13px}}
 td,th{{border-bottom:1px solid #1c2a22;padding:7px 8px;text-align:left}}
 .grade{{display:inline-block;font-size:40px;font-weight:700;padding:6px 18px;border-radius:10px;background:#12241b;color:#7ee2a8}}
 pre{{background:#0a0f0c;border:1px solid #1c2a22;border-radius:8px;padding:10px;overflow-x:auto;font-size:12px;color:#9fe0bd}}
 .sev-critical{{color:#ff5c5c;font-weight:700}} .sev-high{{color:#ff8a4c;font-weight:600}}
 .sev-medium{{color:#ffd24c}} .sev-low{{color:#7ee2a8}} .sev-informational{{color:#8aa094}}
 .vuln{{border-left:3px solid #223028;padding:0 0 0 14px;margin:18px 0}}
</style></head><body><div class="wrap">
 <h1>URL Security Assessment Report</h1>
 <p class="meta">Scan #{ctx['scan_id']} · Generated {html.escape(ctx['generated_at'])} · VSTD</p>
 <div class="card">
   <p><strong>Submitted URL:</strong> {html.escape(str(ctx['url']['original_url']))}<br>
      <strong>Normalized:</strong> {html.escape(str(ctx['url']['normalized_url']))}<br>
      <strong>Domain:</strong> {html.escape(str(ctx['url']['domain']))} &nbsp; 
      <strong>IP:</strong> {html.escape(str(ctx['url']['ip_address'] or 'unresolved'))}</p>
   <p><strong>Scan type:</strong> {html.escape(ctx['scan']['scan_type'])} &nbsp;
      <strong>Status:</strong> {html.escape(ctx['scan']['status'])} &nbsp;
      <strong>Duration:</strong> {ctx['scan']['execution_duration']}s &nbsp;
      <strong>Authorized:</strong> {'yes' if ctx['scan']['authorized'] else 'no'}</p>
 </div>
 <div class="card">
   <span class="grade">{html.escape(ctx['summary']['security_grade'])}</span>
   <p><strong>Overall risk score:</strong> {ctx['summary']['overall_risk_score']}/100
      ({html.escape(ctx['summary']['grade_label'])}) &nbsp;
      <strong>Total findings:</strong> {ctx['summary']['total_findings']}</p>
 </div>
 <h2>Severity distribution</h2>
 <table><tr><th>Severity</th><th>Count</th></tr>{sev_rows}</table>
 <h2>Tool execution summary</h2>
 <table><tr><th>Tool</th><th>Status</th><th>Time</th><th>Error</th></tr>{tool_rows or '<tr><td colspan=4>No tool results.</td></tr>'}</table>
 <p class="meta">Executed: {', '.join(ctx['tools_executed']) or 'none'} ·
    Failed: {', '.join(ctx['tools_failed']) or 'none'} ·
    Unavailable: {', '.join(ctx['tools_unavailable']) or 'none'}</p>
 <h2>Vulnerabilities ({len(vuln_blocks)})</h2>
 {''.join(vuln_blocks) or '<p>No vulnerabilities were identified.</p>'}
 <h2>Limitations &amp; scope</h2>
 <p>{html.escape(ctx['limitations_and_scope'])}</p>
</div></body></html>"""


def _render_pdf(ctx: Dict[str, Any], out_path: str) -> bool:
    """Render a PDF using ReportLab. Returns False if ReportLab is unavailable."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
        )
    except ImportError:
        return False

    doc = SimpleDocTemplate(out_path, pagesize=A4,
                            leftMargin=16 * mm, rightMargin=16 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"VSTD Security Report #{ctx['scan_id']}")
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], textColor=colors.HexColor("#1E4A40"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=colors.HexColor("#1E4A40"))
    body = styles["BodyText"]
    mono = ParagraphStyle("mono", parent=styles["Code"], fontSize=8, leading=10)

    flow: List[Any] = []
    flow.append(Paragraph(f"URL Security Assessment Report — Scan #{ctx['scan_id']}", h1))
    flow.append(Paragraph(f"Generated {ctx['generated_at']}", body))
    flow.append(Spacer(1, 6))

    info = [
        ["Submitted URL", str(ctx["url"]["original_url"])],
        ["Normalized URL", str(ctx["url"]["normalized_url"])],
        ["Domain", str(ctx["url"]["domain"])],
        ["IP address", str(ctx["url"]["ip_address"] or "unresolved")],
        ["Scan type", ctx["scan"]["scan_type"]],
        ["Status", ctx["scan"]["status"]],
        ["Duration (s)", str(ctx["scan"]["execution_duration"])],
        ["Authorized", "yes" if ctx["scan"]["authorized"] else "no"],
        ["Risk score", f"{ctx['summary']['overall_risk_score']}/100"],
        ["Security grade", ctx["summary"]["security_grade"]],
        ["Total findings", str(ctx["summary"]["total_findings"])],
    ]
    t = Table([[Paragraph(f"<b>{k}</b>", body), Paragraph(html.escape(v), body)] for k, v in info],
              colWidths=[45 * mm, 125 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D8CEB9")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1EADC")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    flow.append(t)

    flow.append(Paragraph("Severity distribution", h2))
    dist = ctx["summary"]["severity_distribution"]
    sev = Table([["Severity", "Count"]] + [[s, str(dist.get(s, 0))] for s in _SEVERITY_ORDER],
                colWidths=[60 * mm, 30 * mm])
    sev.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D8CEB9")),
                             ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9E2D4"))]))
    flow.append(sev)

    flow.append(Paragraph("Tool execution summary", h2))
    rows = [["Tool", "Status", "Time (s)"]]
    for tr in ctx["tools"]:
        rows.append([tr["tool_name"], tr["execution_status"], str(tr["execution_time"])])
    if len(rows) == 1:
        rows.append(["-", "-", "-"])
    tt = Table(rows, colWidths=[60 * mm, 60 * mm, 30 * mm])
    tt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D8CEB9")),
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9E2D4"))]))
    flow.append(tt)

    flow.append(PageBreak())
    flow.append(Paragraph(f"Vulnerabilities ({len(ctx['vulnerabilities'])})", h2))
    if not ctx["vulnerabilities"]:
        flow.append(Paragraph("No vulnerabilities were identified.", body))
    for i, v in enumerate(ctx["vulnerabilities"], 1):
        flow.append(Paragraph(f"{i}. {html.escape(v['title'])} "
                              f"[<font color='#C87960'>{html.escape(v['severity'])}</font>]", h2))
        flow.append(Paragraph(html.escape(v["description"]), body))
        detail = f"Category: {v['category']} | Confidence: {v['confidence']} | " \
                 f"Discovered by: {v['discovered_by']}"
        flow.append(Paragraph(html.escape(detail), body))
        if v.get("cve_id") or v.get("cwe_id"):
            flow.append(Paragraph(html.escape(f"CVE: {v.get('cve_id') or '-'} | CWE: {v.get('cwe_id') or '-'}"), body))
        flow.append(Paragraph(html.escape(f"Endpoint: {v.get('affected_endpoint') or 'n/a'}"), body))
        flow.append(Paragraph("<b>Evidence:</b>", body))
        flow.append(Paragraph(html.escape(json.dumps(v.get("evidence") or {}))[:1500], mono))
        if v.get("remediation"):
            flow.append(Paragraph(html.escape(f"Remediation: {v['remediation']}"), body))
        if v.get("references"):
            flow.append(Paragraph("References: " + "; ".join(str(r) for r in v["references"]), mono))
        flow.append(Spacer(1, 8))

    flow.append(Paragraph("Limitations &amp; scope", h2))
    flow.append(Paragraph(html.escape(ctx["limitations_and_scope"]), body))

    doc.build(flow)
    return True


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def generate_report(db: Session, scan: URLScan, fmt: str) -> Optional[GeneratedReport]:
    """Generate a single report format and record it. Returns the row (or None)."""
    fmt = fmt.lower()
    ctx = build_report_context(db, scan)

    if fmt == "json":
        data = json.dumps(ctx, indent=2, default=str).encode("utf-8")
        key = f"{scan.id}/reports/scan_{scan.id}.json"
        location = storage.save_bytes(key, data)
        size = len(data)
    elif fmt == "html":
        text = _render_html(ctx)
        key = f"{scan.id}/reports/scan_{scan.id}.html"
        location = storage.save_text(key, text)
        size = len(text.encode("utf-8"))
    elif fmt == "pdf":
        key = f"{scan.id}/reports/scan_{scan.id}.pdf"
        out_path = str(storage.local_path(key))
        import os
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        if not _render_pdf(ctx, out_path):
            return None
        size = os.path.getsize(out_path)
        location = f"local:{key}"
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    # Replace any prior report of the same format for idempotency.
    existing = (
        db.query(GeneratedReport)
        .filter(GeneratedReport.scan_id == scan.id, GeneratedReport.report_format == fmt)
        .first()
    )
    if existing:
        existing.report_location = location
        existing.file_size = size
        existing.generated_at = datetime.now(timezone.utc)
        row = existing
    else:
        row = GeneratedReport(
            scan_id=scan.id, report_format=fmt,
            report_location=location, file_size=size,
        )
        db.add(row)
    db.flush()
    return row


def generate_all_reports(db: Session, scan: URLScan) -> Dict[str, Optional[GeneratedReport]]:
    """Generate JSON, HTML and PDF reports for a scan."""
    out: Dict[str, Optional[GeneratedReport]] = {}
    for fmt in ("json", "html", "pdf"):
        try:
            out[fmt] = generate_report(db, scan, fmt)
        except Exception as exc:  # never let reporting break the scan
            print(f"[REPORT] Failed to generate {fmt} report for scan {scan.id}: {exc}")
            out[fmt] = None
    return out

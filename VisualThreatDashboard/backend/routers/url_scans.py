"""
URL Security Scanner API router.

Exposes the multi-tool URL assessment platform:

    POST   /url-scans                        submit a URL for scanning
    GET    /url-scans                        scan history (filterable)
    GET    /url-scans/{scan_id}              full scan detail
    GET    /url-scans/{scan_id}/status       lightweight status (polling)
    GET    /url-scans/{scan_id}/results      tool results + vulnerabilities
    POST   /url-scans/{scan_id}/cancel       cancel a queued/running scan
    GET    /url-scans/{scan_id}/report/{fmt} download a PDF/JSON/HTML report

    GET    /url-inventory                    URL management table
    GET    /url-inventory/export             CSV export of the inventory
    GET    /url-inventory/{url_id}           URL detail + scan history
    POST   /url-inventory/{url_id}/rescan    re-scan a known URL
    GET    /url-inventory/{url_id}/compare   compare the latest two scans

    GET    /security-dashboard/summary       headline metrics
    GET    /security-dashboard/overview      full dashboard payload
    GET    /security-tools                   engine availability & execution stats
    GET    /vulnerability-explorer           cross-scan finding search
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import (
    ScannedURL, URLScan, ScanToolResult, ScanVulnerability, GeneratedReport,
    User, UserRole,
)
from ..schemas import (
    URLScanRequest, ScannedURLRow, URLScanOut, ScanToolResultOut,
    GeneratedReportOut, ScanSubmitResponse, DashboardSummary,
)
from ..security.rate_limiter import check_rate_limit
from ..security.rbac import require_operator, require_viewer
from ..services import scan_orchestrator, storage
from ..services.risk_scoring import grade_for_score
from ..services.scan_orchestrator import (
    PASSIVE_TOOLS, ACTIVE_TOOLS,
    STATUS_QUEUED, STATUS_RUNNING, STATUS_COMPLETED, STATUS_COMPLETED_WITH_ERRORS,
    STATUS_FAILED, STATUS_CANCELLED,
)

router = APIRouter(tags=["URL Security Scanner"])

_REPORT_MEDIA = {
    "json": "application/json",
    "html": "text/html",
    "pdf": "application/pdf",
}

# Risk-level filter -> security grade bands.
_RISK_GRADE_MAP = {
    "critical": ["F"],
    "high": ["D", "E"],
    "medium": ["C"],
    "low": ["A", "B"],
}


# ─────────────────────────────────────────────────────────────────────────────
# Scoping helpers (admins see all rows; everyone else only their own)
# ─────────────────────────────────────────────────────────────────────────────

def _is_admin(user: User) -> bool:
    return user.role == UserRole.ADMIN


def _scoped_scans(db: Session, user: User):
    q = db.query(URLScan)
    if not _is_admin(user):
        q = q.filter(URLScan.user_id == user.id)
    return q


def _scoped_urls(db: Session, user: User):
    q = db.query(ScannedURL)
    if not _is_admin(user):
        q = q.filter(ScannedURL.user_id == user.id)
    return q


def _get_scan_or_404(db: Session, user: User, scan_id: int) -> URLScan:
    scan = _scoped_scans(db, user).filter(URLScan.id == scan_id).first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _get_url_or_404(db: Session, user: User, url_id: int) -> ScannedURL:
    row = _scoped_urls(db, user).filter(ScannedURL.id == url_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="URL not found")
    return row


def _latest_scan(db: Session, url_id: int) -> Optional[URLScan]:
    return (
        db.query(URLScan)
        .filter(URLScan.url_id == url_id)
        .order_by(URLScan.id.desc())
        .first()
    )


# ─────────────────────────────────────────────────────────────────────────────
# Submission
# ─────────────────────────────────────────────────────────────────────────────

@router.post("/url-scans", response_model=ScanSubmitResponse, status_code=201)
async def submit_url_scan(
    request: Request,
    payload: URLScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
):
    """Validate & queue a URL security scan (Operator+)."""
    check_rate_limit(request, "url_scan_submit", max_requests=20, window_seconds=60)

    scan, error = scan_orchestrator.create_scan(
        db,
        user_id=current_user.id,
        raw_url=payload.url,
        scan_type=payload.scan_type,
        authorized=payload.authorized,
        requested_tools=payload.tools,
        options=payload.options or {},
    )
    if error is not None:
        raise HTTPException(status_code=400, detail=error)

    already_running = scan.scan_status in (STATUS_QUEUED, STATUS_RUNNING) and scan.started_at is not None
    if not already_running:
        scan_orchestrator.launch_scan(scan.id)

    message = (
        "An identical scan is already in progress; returning the existing scan."
        if already_running
        else "Scan queued successfully."
    )
    return ScanSubmitResponse(
        scan_id=scan.id, url_id=scan.url_id, status=scan.scan_status, message=message,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Scan history & detail
# ─────────────────────────────────────────────────────────────────────────────

@router.get("/url-scans", response_model=List[URLScanOut])
def list_url_scans(
    url_id: Optional[int] = None,
    status: Optional[str] = None,
    scan_type: Optional[str] = None,
    skip: int = 0,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List scan history with optional filters."""
    q = _scoped_scans(db, current_user)
    if url_id is not None:
        q = q.filter(URLScan.url_id == url_id)
    if status:
        q = q.filter(URLScan.scan_status == status)
    if scan_type:
        q = q.filter(URLScan.scan_type == scan_type)
    return q.order_by(URLScan.created_at.desc()).offset(skip).limit(limit).all()


@router.get("/url-scans/{scan_id}")
def get_url_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Full scan detail: scan, target URL, tool results, vulnerabilities and reports."""
    scan = _get_scan_or_404(db, current_user, scan_id)
    url_row = db.query(ScannedURL).filter(ScannedURL.id == scan.url_id).first()
    tools = (
        db.query(ScanToolResult).filter(ScanToolResult.scan_id == scan.id)
        .order_by(ScanToolResult.tool_name.asc()).all()
    )
    vulns = (
        db.query(ScanVulnerability).filter(ScanVulnerability.scan_id == scan.id)
        .order_by(ScanVulnerability.risk_score.desc(), ScanVulnerability.id.asc()).all()
    )
    reports = (
        db.query(GeneratedReport).filter(GeneratedReport.scan_id == scan.id)
        .order_by(GeneratedReport.report_format.asc()).all()
    )
    return {
        "scan": URLScanOut.model_validate(scan).model_dump(),
        "url": {
            "id": url_row.id if url_row else None,
            "original_url": url_row.original_url if url_row else None,
            "normalized_url": url_row.normalized_url if url_row else None,
            "domain": url_row.domain if url_row else None,
            "ip_address": url_row.ip_address if url_row else None,
        },
        "tools": [ScanToolResultOut.model_validate(t).model_dump() for t in tools],
        "vulnerabilities": [
            _vuln_dict(v) for v in vulns
        ],
        "reports": [GeneratedReportOut.model_validate(r).model_dump() for r in reports],
    }


@router.get("/url-scans/{scan_id}/status")
def get_scan_status(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Lightweight status payload for live progress monitoring."""
    scan = _get_scan_or_404(db, current_user, scan_id)
    done = len(scan.tools_executed or [])
    failed = len(scan.tools_failed or [])
    unavailable = len(scan.tools_unavailable or [])
    planned = len(scan.requested_tools or [])
    return {
        "scan_id": scan.id,
        "status": scan.scan_status,
        "scan_type": scan.scan_type,
        "planned_tools": planned,
        "tools_executed": done,
        "tools_failed": failed,
        "tools_unavailable": unavailable,
        "progress": 100 if scan.scan_status in
                    (STATUS_COMPLETED, STATUS_COMPLETED_WITH_ERRORS, STATUS_FAILED, STATUS_CANCELLED)
                    else (0 if scan.scan_status == STATUS_QUEUED else 50),
        "total_findings": scan.total_findings,
        "overall_risk_score": scan.overall_risk_score,
        "security_grade": scan.security_grade,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "execution_duration": scan.execution_duration,
        "error_message": scan.error_message,
    }


@router.get("/url-scans/{scan_id}/results")
def get_scan_results(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Tool execution results and normalized vulnerabilities for a scan."""
    scan = _get_scan_or_404(db, current_user, scan_id)
    tools = (
        db.query(ScanToolResult).filter(ScanToolResult.scan_id == scan.id)
        .order_by(ScanToolResult.tool_name.asc()).all()
    )
    vulns = (
        db.query(ScanVulnerability).filter(ScanVulnerability.scan_id == scan.id)
        .order_by(ScanVulnerability.risk_score.desc(), ScanVulnerability.id.asc()).all()
    )
    return {
        "scan_id": scan.id,
        "status": scan.scan_status,
        "tools": [ScanToolResultOut.model_validate(t).model_dump() for t in tools],
        "vulnerabilities": [_vuln_dict(v) for v in vulns],
    }


@router.post("/url-scans/{scan_id}/cancel")
async def cancel_url_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
) -> Dict[str, Any]:
    """Cancel a queued or running scan."""
    scan = _get_scan_or_404(db, current_user, scan_id)
    if scan.scan_status in (STATUS_COMPLETED, STATUS_COMPLETED_WITH_ERRORS, STATUS_FAILED, STATUS_CANCELLED):
        raise HTTPException(status_code=400, detail=f"Cannot cancel a scan in status '{scan.scan_status}'")

    cancelled_task = scan_orchestrator.cancel_scan(scan.id)
    # If the task was not live (e.g. still queued behind the semaphore) mark it here.
    db.refresh(scan)
    if scan.scan_status not in (STATUS_CANCELLED,):
        scan.scan_status = STATUS_CANCELLED
        scan.completed_at = datetime.now(timezone.utc)
        url_row = db.query(ScannedURL).filter(ScannedURL.id == scan.url_id).first()
        if url_row is not None:
            url_row.scan_status = STATUS_CANCELLED
        db.commit()
    return {"scan_id": scan.id, "status": STATUS_CANCELLED, "task_cancelled": cancelled_task}


@router.get("/url-scans/{scan_id}/report/{fmt}")
def download_report(
    scan_id: int,
    fmt: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Download a generated report (pdf | json | html)."""
    scan = _get_scan_or_404(db, current_user, scan_id)
    fmt = fmt.lower()
    if fmt not in _REPORT_MEDIA:
        raise HTTPException(status_code=400, detail="Unsupported report format. Use pdf, json or html.")

    report = (
        db.query(GeneratedReport)
        .filter(GeneratedReport.scan_id == scan.id, GeneratedReport.report_format == fmt)
        .order_by(GeneratedReport.generated_at.desc())
        .first()
    )
    if report is None:
        # Generate on demand (e.g. the PDF dependency was installed after the scan).
        from ..services import report_generator
        try:
            report = report_generator.generate_report(db, scan, fmt)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Report generation failed: {exc}")
        if report is None:
            raise HTTPException(
                status_code=503,
                detail=f"Report format '{fmt}' is unavailable "
                       f"(missing optional dependency).",
            )
        db.commit()

    try:
        data = storage.read_bytes(report.report_location)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Report artifact is missing from storage.")

    filename = f"vstd_scan_{scan.id}.{fmt}"
    return Response(
        content=data,
        media_type=_REPORT_MEDIA[fmt],
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ─────────────────────────────────────────────────────────────────────────────
# URL inventory / management
# ─────────────────────────────────────────────────────────────────────────────

@router.get("/url-inventory", response_model=List[ScannedURLRow])
def list_url_inventory(
    q: Optional[str] = None,
    risk: Optional[str] = None,
    status: Optional[str] = None,
    sort: str = "last_scanned",
    order: str = "desc",
    skip: int = 0,
    limit: int = Query(50, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """URL management table with full-text search, filters and sorting."""
    query = _scoped_urls(db, current_user)

    if q:
        needle = f"%{q.strip().lower()}%"
        query = query.filter(or_(
            func.lower(ScannedURL.normalized_url).like(needle),
            func.lower(ScannedURL.domain).like(needle),
            func.lower(ScannedURL.original_url).like(needle),
        ))
    if status:
        query = query.filter(ScannedURL.scan_status == status)
    if risk:
        grades = _RISK_GRADE_MAP.get(risk.lower())
        if grades:
            query = query.filter(ScannedURL.security_grade.in_(grades))

    sort_col = {
        "risk_score": ScannedURL.overall_risk_score,
        "domain": ScannedURL.domain,
        "last_scanned": ScannedURL.last_scanned_at,
        "created": ScannedURL.created_at,
    }.get(sort, ScannedURL.last_scanned_at)
    query = query.order_by(sort_col.asc() if order.lower() == "asc" else sort_col.desc())

    rows = query.offset(skip).limit(limit).all()
    return [_url_row(db, r) for r in rows]


@router.get("/url-inventory/export")
def export_url_inventory(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Export the URL inventory as CSV."""
    rows = _scoped_urls(db, current_user).order_by(ScannedURL.last_scanned_at.desc()).all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "URL", "Domain", "IP Address", "Last Scanned", "Total Scans",
        "Critical", "High", "Medium", "Low", "Risk Score", "Grade", "Status",
    ])
    for row in rows:
        latest = _latest_scan(db, row.id)
        writer.writerow([
            row.normalized_url,
            row.domain,
            row.ip_address or "",
            row.last_scanned_at.isoformat() if row.last_scanned_at else "",
            row.total_scans or 0,
            latest.critical_count if latest else 0,
            latest.high_count if latest else 0,
            latest.medium_count if latest else 0,
            latest.low_count if latest else 0,
            row.overall_risk_score or 0.0,
            row.security_grade or "",
            row.scan_status or "",
        ])
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="vstd_url_inventory.csv"'},
    )


@router.get("/url-inventory/{url_id}")
def get_url_detail(
    url_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """URL detail with its complete, immutable scan history."""
    row = _get_url_or_404(db, current_user, url_id)
    history = (
        db.query(URLScan).filter(URLScan.url_id == row.id)
        .order_by(URLScan.created_at.desc()).all()
    )
    return {
        "url": _url_row(db, row).model_dump(),
        "scan_history": [URLScanOut.model_validate(s).model_dump() for s in history],
    }


@router.post("/url-inventory/{url_id}/rescan", response_model=ScanSubmitResponse, status_code=201)
async def rescan_url(
    request: Request,
    url_id: int,
    scan_type: str = Query("passive"),
    authorized: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
):
    """Re-scan a previously submitted URL. A new history record is always created."""
    check_rate_limit(request, "url_scan_submit", max_requests=20, window_seconds=60)
    row = _get_url_or_404(db, current_user, url_id)

    scan, error = scan_orchestrator.create_scan(
        db,
        user_id=current_user.id,
        raw_url=row.normalized_url,
        scan_type=scan_type,
        authorized=authorized,
        requested_tools=None,
        options={},
    )
    if error is not None:
        raise HTTPException(status_code=400, detail=error)

    already_running = scan.scan_status in (STATUS_QUEUED, STATUS_RUNNING) and scan.started_at is not None
    if not already_running:
        scan_orchestrator.launch_scan(scan.id)
    return ScanSubmitResponse(
        scan_id=scan.id, url_id=scan.url_id, status=scan.scan_status,
        message="Existing scan in progress." if already_running else "Re-scan queued.",
    )


@router.get("/url-inventory/{url_id}/compare")
def compare_url_scans(
    url_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Side-by-side comparison of the two most recent scans of a URL."""
    row = _get_url_or_404(db, current_user, url_id)
    scans = (
        db.query(URLScan).filter(URLScan.url_id == row.id)
        .order_by(URLScan.created_at.desc()).limit(2).all()
    )
    if len(scans) < 2:
        raise HTTPException(status_code=400, detail="At least two scans are required to compare.")

    latest, previous = scans[0], scans[1]
    latest_v = db.query(ScanVulnerability).filter(ScanVulnerability.scan_id == latest.id).all()
    prev_v = db.query(ScanVulnerability).filter(ScanVulnerability.scan_id == previous.id).all()

    latest_fp = {v.fingerprint: v for v in latest_v}
    prev_fp = {v.fingerprint: v for v in prev_v}

    new_findings = [_vuln_dict(latest_fp[fp]) for fp in latest_fp.keys() - prev_fp.keys()]
    resolved_findings = [_vuln_dict(prev_fp[fp]) for fp in prev_fp.keys() - latest_fp.keys()]
    persisting = [_vuln_dict(latest_fp[fp]) for fp in latest_fp.keys() & prev_fp.keys()]

    return {
        "url": row.normalized_url,
        "latest": URLScanOut.model_validate(latest).model_dump(),
        "previous": URLScanOut.model_validate(previous).model_dump(),
        "delta": {
            "risk_score": round((latest.overall_risk_score or 0.0) - (previous.overall_risk_score or 0.0), 1),
            "total_findings": (latest.total_findings or 0) - (previous.total_findings or 0),
        },
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persisting_findings": persisting,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Dashboard analytics
# ─────────────────────────────────────────────────────────────────────────────

@router.get("/security-dashboard/summary", response_model=DashboardSummary)
def dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Headline metrics for the security dashboard."""
    url_q = _scoped_urls(db, current_user)
    scan_q = _scoped_scans(db, current_user)

    total_urls = url_q.count()
    total_scans = scan_q.count()
    completed = scan_q.filter(URLScan.scan_status == STATUS_COMPLETED).count()
    running = scan_q.filter(URLScan.scan_status.in_((STATUS_QUEUED, STATUS_RUNNING))).count()
    failed = scan_q.filter(URLScan.scan_status == STATUS_FAILED).count()

    agg = scan_q.with_entities(
        func.coalesce(func.sum(URLScan.critical_count), 0),
        func.coalesce(func.sum(URLScan.high_count), 0),
        func.coalesce(func.sum(URLScan.medium_count), 0),
        func.coalesce(func.sum(URLScan.low_count), 0),
        func.coalesce(func.sum(URLScan.informational_count), 0),
    ).one()
    critical, high, medium, low, informational = agg

    avg_score = url_q.with_entities(
        func.coalesce(func.avg(ScannedURL.overall_risk_score), 0.0)
    ).scalar()
    average_grade = grade_for_score(float(avg_score or 0.0))

    return DashboardSummary(
        total_urls=total_urls, total_scans=total_scans, completed_scans=completed,
        running_scans=running, failed_scans=failed,
        critical_count=int(critical), high_count=int(high), medium_count=int(medium),
        low_count=int(low), informational_count=int(informational),
        overall_security_score=round(float(avg_score or 0.0), 1),
        average_grade=average_grade,
    )


@router.get("/security-dashboard/overview")
def dashboard_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Complete dashboard payload: metrics, activity, distributions and rankings."""
    scan_q = _scoped_scans(db, current_user)
    url_q = _scoped_urls(db, current_user)

    agg = scan_q.with_entities(
        func.coalesce(func.sum(URLScan.critical_count), 0),
        func.coalesce(func.sum(URLScan.high_count), 0),
        func.coalesce(func.sum(URLScan.medium_count), 0),
        func.coalesce(func.sum(URLScan.low_count), 0),
        func.coalesce(func.sum(URLScan.informational_count), 0),
    ).one()
    severity_distribution = {
        "Critical": int(agg[0]), "High": int(agg[1]), "Medium": int(agg[2]),
        "Low": int(agg[3]), "Informational": int(agg[4]),
    }

    status_rows = dict(
        scan_q.with_entities(URLScan.scan_status, func.count(URLScan.id))
        .group_by(URLScan.scan_status).all()
    )

    recent = scan_q.order_by(URLScan.created_at.desc()).limit(10).all()
    recent_activity = [
        {
            "scan_id": s.id, "url_id": s.url_id, "status": s.scan_status,
            "scan_type": s.scan_type, "total_findings": s.total_findings,
            "risk_score": s.overall_risk_score, "grade": s.security_grade,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in recent
    ]

    top_domains = [
        {
            "url_id": r.id, "domain": r.domain, "normalized_url": r.normalized_url,
            "risk_score": r.overall_risk_score, "grade": r.security_grade,
            "total_scans": r.total_scans,
        }
        for r in url_q.order_by(ScannedURL.overall_risk_score.desc()).limit(10).all()
    ]

    vuln_q = db.query(ScanVulnerability).join(URLScan, URLScan.id == ScanVulnerability.scan_id)
    if not _is_admin(current_user):
        vuln_q = vuln_q.filter(URLScan.user_id == current_user.id)
    category_rows = (
        vuln_q.with_entities(ScanVulnerability.category, func.count(ScanVulnerability.id))
        .group_by(ScanVulnerability.category)
        .order_by(func.count(ScanVulnerability.id).desc()).limit(10).all()
    )
    vulnerability_by_category = [{"category": c, "count": int(n)} for c, n in category_rows]

    latest_reports = (
        db.query(GeneratedReport).join(URLScan, URLScan.id == GeneratedReport.scan_id)
        .filter(*_scan_owner_filter(current_user))
        .order_by(GeneratedReport.generated_at.desc()).limit(10).all()
    )

    avg_score = url_q.with_entities(func.coalesce(func.avg(ScannedURL.overall_risk_score), 0.0)).scalar()

    return {
        "metrics": {
            "total_urls": url_q.count(),
            "total_scans": scan_q.count(),
            "overall_security_score": round(float(avg_score or 0.0), 1),
            "severity_distribution": severity_distribution,
        },
        "scan_status": status_rows,
        "recent_activity": recent_activity,
        "vulnerability_distribution": {
            "by_severity": severity_distribution,
            "by_category": vulnerability_by_category,
        },
        "most_vulnerable_domains": top_domains,
        "latest_reports": [
            {
                "report_id": r.id, "scan_id": r.scan_id, "format": r.report_format,
                "file_size": r.file_size,
                "generated_at": r.generated_at.isoformat() if r.generated_at else None,
            }
            for r in latest_reports
        ],
    }


@router.get("/security-tools")
def security_tools_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Engine availability (live) plus per-tool execution statistics."""
    catalog = scan_orchestrator.tool_catalog()

    stats_q = db.query(
        ScanToolResult.tool_name, ScanToolResult.execution_status, func.count(ScanToolResult.id)
    ).join(URLScan, URLScan.id == ScanToolResult.scan_id)
    if not _is_admin(current_user):
        stats_q = stats_q.filter(URLScan.user_id == current_user.id)
    stats: Dict[str, Dict[str, int]] = {}
    for tool, status, count in stats_q.group_by(ScanToolResult.tool_name, ScanToolResult.execution_status).all():
        stats.setdefault(tool, {})[status] = int(count)

    for entry in catalog:
        entry["stats"] = stats.get(entry["tool"], {})
    return {"tools": catalog, "passive": PASSIVE_TOOLS, "active": ACTIVE_TOOLS}


@router.get("/vulnerability-explorer")
def vulnerability_explorer(
    q: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    tool: Optional[str] = None,
    url_id: Optional[int] = None,
    skip: int = 0,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
) -> Dict[str, Any]:
    """Search normalized findings across every scan."""
    query = db.query(ScanVulnerability).join(URLScan, URLScan.id == ScanVulnerability.scan_id)
    if not _is_admin(current_user):
        query = query.filter(URLScan.user_id == current_user.id)
    if severity:
        query = query.filter(ScanVulnerability.severity == severity)
    if category:
        query = query.filter(ScanVulnerability.category == category)
    if tool:
        query = query.filter(ScanVulnerability.discovered_by == tool)
    if url_id is not None:
        query = query.filter(ScanVulnerability.url_id == url_id)
    if q:
        needle = f"%{q.strip().lower()}%"
        query = query.filter(or_(
            func.lower(ScanVulnerability.title).like(needle),
            func.lower(ScanVulnerability.description).like(needle),
            func.lower(ScanVulnerability.affected_endpoint).like(needle),
        ))

    total = query.count()
    rows = (
        query.order_by(ScanVulnerability.risk_score.desc(), ScanVulnerability.discovered_at.desc())
        .offset(skip).limit(limit).all()
    )
    return {"total": total, "items": [_vuln_dict(v) for v in rows]}


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _scan_owner_filter(user: User):
    if _is_admin(user):
        return []
    return [URLScan.user_id == user.id]


def _vuln_dict(v: ScanVulnerability) -> Dict[str, Any]:
    return {
        "id": v.id,
        "scan_id": v.scan_id,
        "url_id": v.url_id,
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


def _url_row(db: Session, row: ScannedURL) -> ScannedURLRow:
    latest = _latest_scan(db, row.id)
    return ScannedURLRow(
        id=row.id, original_url=row.original_url, normalized_url=row.normalized_url,
        domain=row.domain, ip_address=row.ip_address, scan_status=row.scan_status,
        overall_risk_score=row.overall_risk_score or 0.0, security_grade=row.security_grade,
        total_scans=row.total_scans or 0, created_at=row.created_at,
        last_scanned_at=row.last_scanned_at,
        critical_count=latest.critical_count if latest else 0,
        high_count=latest.high_count if latest else 0,
        medium_count=latest.medium_count if latest else 0,
        low_count=latest.low_count if latest else 0,
        latest_scan_id=latest.id if latest else None,
    )

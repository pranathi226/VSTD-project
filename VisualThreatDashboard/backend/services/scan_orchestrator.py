"""
Scan orchestration for the multi-tool URL Security Scanner.

This module owns the end-to-end lifecycle of a URL scan:

    create_scan        validate / normalize / persist the request, resolve the
                       tool plan and enqueue a ``URLScan`` row
    execute_scan       run every selected engine asynchronously, persist raw +
                       parsed tool output, normalize and de-duplicate findings,
                       compute the risk score & grade, generate reports and
                       finalise the scan status

Design guarantees
-----------------
* **No fabricated results.** An engine that is not installed, times out or
  crashes is recorded with ``unavailable`` / ``failed`` / ``timeout`` status and
  its findings are simply absent — never invented.
* **Partial results survive.** One failing engine never aborts the scan; the
  remaining engines still produce a consolidated report.
* **Bounded concurrency.** A process-wide semaphore limits how many scans run at
  once, and each individual tool has a hard wall-clock timeout.
* **Nothing is overwritten.** Every scan is a new ``URLScan`` row; re-scanning a
  URL appends history rather than mutating the previous report.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..config import settings
from ..database import SessionLocal
from ..models import ScannedURL, URLScan, ScanToolResult, ScanVulnerability
from ..scanners.base import BaseScanner, ScannerOutput, NormalizedFinding
from ..scanners.web_analysis import WebAnalysisScanner
from ..scanners.url_tools import EXTERNAL_URL_TOOLS
from ..scanners.reputation import REPUTATION_SCANNERS
from ..security.url_validation import normalize_and_validate_url, URLValidationError
from ..utils.audit import log_audit_event
from . import storage, report_generator
from .risk_scoring import compute_risk_score, grade_for_score

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

#: Non-intrusive engines that are always safe to run.
PASSIVE_TOOLS = [
    "web_analysis",
    "sslyze",
    "testssl",
    "whatweb",
    "dnsrecon",
    "subfinder",
    "httpx",
    "safebrowsing",
    "virustotal",
    "urlhaus",
    "abuseipdb",
]

#: Intrusive engines that require an explicit authorization acknowledgement.
ACTIVE_TOOLS = ["nmap", "nuclei", "zap", "wapiti", "nikto"]

# Statuses used by ``URLScan.scan_status``.
STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_COMPLETED_WITH_ERRORS = "completed_with_errors"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"

_TERMINAL_STATUSES = {STATUS_COMPLETED, STATUS_COMPLETED_WITH_ERRORS, STATUS_FAILED, STATUS_CANCELLED}

_SEVERITY_ALIASES = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Informational", "informational": "Informational",
    "unknown": "Low", "": "Low",
}
_CONFIDENCE_ALIASES = {
    "confirmed": "Confirmed", "high": "High", "medium": "Medium",
    "low": "Low", "informational": "Informational", "info": "Informational",
    "unknown": "Medium", "": "Medium",
}
# Per-finding risk contribution used to sort findings in reports.
_FINDING_RISK = {
    "Critical": 100.0, "High": 75.0, "Medium": 50.0, "Low": 25.0, "Informational": 5.0,
}


# ─────────────────────────────────────────────────────────────────────────────
# Scanner catalogue
# ─────────────────────────────────────────────────────────────────────────────

def _build_catalogue() -> Dict[str, BaseScanner]:
    catalogue: Dict[str, BaseScanner] = {WebAnalysisScanner.name: WebAnalysisScanner()}
    for cls in EXTERNAL_URL_TOOLS:
        catalogue[cls.name] = cls()
    for cls in REPUTATION_SCANNERS:
        catalogue[cls.name] = cls()
    return catalogue


SCANNERS: Dict[str, BaseScanner] = _build_catalogue()

# Concurrency limiter shared by every running scan in this process.
_SCAN_SEMAPHORE = asyncio.Semaphore(max(1, settings.URL_SCAN_MAX_CONCURRENT))
# Live background tasks, keyed by scan id, so a scan can be cancelled.
_RUNNING_TASKS: Dict[int, asyncio.Task] = {}
# Strong references to fire-and-forget tasks (prevents premature GC).
_BACKGROUND_TASKS: set = set()


def tool_catalog() -> List[Dict[str, Any]]:
    """Describe every known engine, its availability and required authorization."""
    out: List[Dict[str, Any]] = []
    for tid in PASSIVE_TOOLS + ACTIVE_TOOLS:
        scanner = SCANNERS.get(tid)
        if scanner is None:
            continue
        entry: Dict[str, Any] = {
            "tool": tid,
            "description": scanner.description,
            "active": tid in ACTIVE_TOOLS,
            "requires_authorization": bool(getattr(scanner, "requires_authorization", False)),
            "installed": None,
            "version": None,
        }
        if hasattr(scanner, "is_available"):
            try:
                entry["installed"] = bool(scanner.is_available())
                if entry["installed"]:
                    entry["version"] = scanner.version()
            except Exception:
                entry["installed"] = False
        else:
            entry["installed"] = True  # in-process scanner always available
        out.append(entry)
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Plan resolution
# ─────────────────────────────────────────────────────────────────────────────

def resolve_scan_plan(
    scan_type: str,
    authorized: bool,
    requested_tools: Optional[List[str]],
    domain: str,
) -> Tuple[List[str], List[Dict[str, str]], str]:
    """
    Decide which engines may run for this target.

    Returns ``(tools, blocked, scope_notes)`` where ``blocked`` lists engines that
    were requested but suppressed together with the policy reason.
    """
    scan_type = (scan_type or "passive").lower()
    if requested_tools:
        selected = [t for t in requested_tools if t in SCANNERS]
        unknown = [t for t in requested_tools if t not in SCANNERS]
    else:
        selected = list(PASSIVE_TOOLS)
        if scan_type == "active":
            selected += list(ACTIVE_TOOLS)
        unknown = []

    blocked: List[Dict[str, str]] = [{"tool": t, "reason": "unknown tool identifier"} for t in unknown]

    active_selected = [t for t in selected if t in ACTIVE_TOOLS]
    allowlist_ok = (
        not settings.ACTIVE_SCAN_ALLOWLIST
        or domain.lower() in settings.ACTIVE_SCAN_ALLOWLIST
        or any(domain.lower().endswith("." + d) for d in settings.ACTIVE_SCAN_ALLOWLIST)
    )
    for tid in active_selected:
        if not settings.ALLOW_ACTIVE_SCANNING:
            blocked.append({"tool": tid, "reason": "active scanning disabled by server policy"})
        elif not authorized:
            blocked.append({"tool": tid, "reason": "authorization acknowledgement missing"})
        elif not allowlist_ok:
            blocked.append({"tool": tid, "reason": "domain is outside the configured active-scan allowlist"})

    blocked_ids = {b["tool"] for b in blocked}
    tools = [t for t in selected if t not in blocked_ids]

    notes = (
        f"Scan type: {scan_type}. Tools executed: {', '.join(tools) or 'none'}. "
        f"Authorization acknowledged: {'yes' if authorized else 'no'}. "
    )
    if blocked:
        notes += "Suppressed engines: " + "; ".join(f"{b['tool']} ({b['reason']})" for b in blocked) + ". "
    notes += (
        "Only domains with explicit written authorization may be actively tested. "
        "No destructive, denial-of-service or brute-force tests are ever performed."
    )
    return tools, blocked, notes


# ─────────────────────────────────────────────────────────────────────────────
# Persisting a submission
# ─────────────────────────────────────────────────────────────────────────────

def create_scan(
    db: Session,
    user_id: int,
    raw_url: str,
    scan_type: str = "passive",
    authorized: bool = False,
    requested_tools: Optional[List[str]] = None,
    options: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[URLScan], Optional[str]]:
    """
    Validate, normalize and persist a scan request.

    Returns ``(scan, error)``. ``error`` is set (and ``scan`` is None) when the
    URL fails validation. If an identical scan is already queued or running the
    existing row is returned so duplicate jobs are not created.
    """
    try:
        url, ips = normalize_and_validate_url(raw_url, allow_private_in_dev=True)
    except URLValidationError as exc:
        return None, str(exc)

    domain = url.host
    ip_address = ips[0] if ips else None

    url_row = (
        db.query(ScannedURL)
        .filter(ScannedURL.user_id == user_id, ScannedURL.normalized_url == url.normalized)
        .first()
    )
    if url_row is None:
        url_row = ScannedURL(
            user_id=user_id,
            original_url=url.original,
            normalized_url=url.normalized,
            domain=domain,
            ip_address=ip_address,
            scan_status=STATUS_QUEUED,
        )
        db.add(url_row)
        db.flush()

    # Duplicate-job prevention: reuse an in-flight scan for the same URL.
    in_flight = (
        db.query(URLScan)
        .filter(
            URLScan.url_id == url_row.id,
            URLScan.scan_status.in_((STATUS_QUEUED, STATUS_RUNNING)),
        )
        .first()
    )
    if in_flight is not None:
        db.commit()
        return in_flight, None

    tools, _blocked, scope_notes = resolve_scan_plan(scan_type, authorized, requested_tools, domain)

    scan = URLScan(
        url_id=url_row.id,
        user_id=user_id,
        scan_type=(scan_type or "passive").lower(),
        scan_status=STATUS_QUEUED,
        authorized=bool(authorized),
        scope_notes=scope_notes,
        requested_tools=tools,
        scan_options=options or {},
        tools_executed=[],
        tools_failed=[],
        tools_unavailable=[],
    )
    db.add(scan)
    url_row.scan_status = STATUS_QUEUED
    if ip_address:
        url_row.ip_address = ip_address
    db.commit()
    db.refresh(scan)

    log_audit_event(
        db, "URL_SCAN_QUEUED", user_id=user_id,
        resource="url_scan", resource_id=str(scan.id),
        details={"url": url.normalized, "scan_type": scan.scan_type, "tools": tools},
    )
    return scan, None


# ─────────────────────────────────────────────────────────────────────────────
# Execution
# ─────────────────────────────────────────────────────────────────────────────

def launch_scan(scan_id: int) -> None:
    """Schedule ``execute_scan`` on the running event loop (fire-and-forget)."""
    loop = asyncio.get_running_loop()
    task = loop.create_task(execute_scan(scan_id))
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)


def cancel_scan(scan_id: int) -> bool:
    """Request cancellation of a running scan. Returns True if a task was cancelled."""
    task = _RUNNING_TASKS.get(scan_id)
    if task is not None and not task.done():
        task.cancel()
        return True
    return False


def resume_pending_scans() -> int:
    """Re-launch scans left queued/running by a previous process (called at startup)."""
    db = SessionLocal()
    try:
        rows = (
            db.query(URLScan)
            .filter(URLScan.scan_status.in_((STATUS_QUEUED, STATUS_RUNNING)))
            .all()
        )
        pending = [r.id for r in rows if (r.requested_tools or [])]
    finally:
        db.close()

    for sid in pending:
        launch_scan(sid)
    return len(pending)


def scan_workdir(scan_id: int) -> str:
    """Per-scan scratch directory for tools that emit files."""
    base = Path(settings.ARTIFACT_DIR)
    if not base.is_absolute():
        base = settings.PROJECT_ROOT / base
    work = base / str(scan_id) / "work"
    work.mkdir(parents=True, exist_ok=True)
    return str(work)


async def _run_one(scanner: BaseScanner, target: str, options: Dict[str, Any]) -> ScannerOutput:
    try:
        return await scanner.scan(target, options)
    except Exception as exc:  # never let one engine abort the scan
        return ScannerOutput(
            scanner_name=getattr(scanner, "name", "unknown"),
            target=target, status="failed", raw_output="", parsed_result={},
            findings=[], threat_score=0.0, risk_level="Informational",
            duration_seconds=0.0, error_message=str(exc),
        )


async def _run_tools(
    tool_ids: List[str], target: str, options: Dict[str, Any]
) -> List[ScannerOutput]:
    tasks = []
    for tid in tool_ids:
        scanner = SCANNERS.get(tid)
        if scanner is None:
            continue
        tasks.append(_run_one(scanner, target, options))
    if not tasks:
        return []
    return list(await asyncio.gather(*tasks))


async def execute_scan(scan_id: int) -> None:
    """Background worker: run every selected engine and persist the consolidated result."""
    task = asyncio.current_task()
    if task is not None:
        _RUNNING_TASKS[scan_id] = task
    acquired = False
    try:
        await _SCAN_SEMAPHORE.acquire()
        acquired = True
        await _execute_inner(scan_id)
    except asyncio.CancelledError:
        _mark_cancelled(scan_id)
        raise
    finally:
        if acquired:
            _SCAN_SEMAPHORE.release()
        _RUNNING_TASKS.pop(scan_id, None)


async def _execute_inner(scan_id: int) -> None:
    db = SessionLocal()
    try:
        scan = db.query(URLScan).filter(URLScan.id == scan_id).first()
        if scan is None or scan.scan_status in _TERMINAL_STATUSES:
            return
        url_row = db.query(ScannedURL).filter(ScannedURL.id == scan.url_id).first()
        if url_row is None:
            return

        # Clear any partial artifacts left by a previous interrupted run.
        db.query(ScanToolResult).filter(ScanToolResult.scan_id == scan.id).delete()
        db.query(ScanVulnerability).filter(ScanVulnerability.scan_id == scan.id).delete()

        scan.scan_status = STATUS_RUNNING
        scan.started_at = datetime.now(timezone.utc)
        url_row.scan_status = STATUS_RUNNING
        db.commit()

        tools = list(scan.requested_tools or [])
        options = dict(scan.scan_options or {})
        options["workdir"] = scan_workdir(scan.id)
        options["host"] = url_row.domain
        target = url_row.normalized_url

        started = scan.started_at
        results = await _run_tools(tools, target, options)

        _persist_results(db, scan, url_row, results, started)
        log_audit_event(
            db, "URL_SCAN_COMPLETED", user_id=scan.user_id,
            resource="url_scan", resource_id=str(scan.id),
            details={
                "status": scan.scan_status, "total_findings": scan.total_findings,
                "risk_score": scan.overall_risk_score, "grade": scan.security_grade,
            },
        )
    except Exception as exc:  # pragma: no cover - defensive
        scan = db.query(URLScan).filter(URLScan.id == scan_id).first()
        if scan is not None and scan.scan_status not in _TERMINAL_STATUSES:
            scan.scan_status = STATUS_FAILED
            scan.error_message = str(exc)
            scan.completed_at = datetime.now(timezone.utc)
            url_row = db.query(ScannedURL).filter(ScannedURL.id == scan.url_id).first()
            if url_row is not None:
                url_row.scan_status = STATUS_FAILED
            db.commit()
    finally:
        db.close()


def _persist_results(
    db: Session,
    scan: URLScan,
    url_row: ScannedURL,
    results: List[ScannerOutput],
    started: Optional[datetime],
) -> None:
    """Normalize raw engine output, de-duplicate, score and persist everything."""
    now = datetime.now(timezone.utc)
    if started is not None:
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        scan.execution_duration = round((now - started).total_seconds(), 2)

    executed: List[str] = []
    failed: List[str] = []
    unavailable: List[str] = []
    collected: List[Tuple[str, NormalizedFinding]] = []

    for out in results:
        raw_ref = None
        if out.raw_output:
            raw_ref = storage.save_text(
                f"{scan.id}/tools/{out.scanner_name}.raw.txt", out.raw_output
            )
        db.add(ScanToolResult(
            scan_id=scan.id,
            tool_name=out.scanner_name,
            tool_version=_tool_version(out.scanner_name),
            execution_status=out.status,
            raw_output_location=raw_ref,
            parsed_output=out.parsed_result or {},
            error_message=out.error_message,
            execution_time=round(out.duration_seconds or 0.0, 3),
        ))
        if out.status == "completed":
            executed.append(out.scanner_name)
        elif out.status == "unavailable":
            unavailable.append(out.scanner_name)
        else:
            failed.append(out.scanner_name)
        for finding in out.findings:
            collected.append((out.scanner_name, finding))

    deduped = _dedupe_findings(collected)

    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for tool, finding, also in deduped:
        severity = _normalize_severity(finding.severity)
        severity_counts[severity] += 1
        evidence = dict(finding.evidence or {})
        if also:
            evidence["also_reported_by"] = sorted(set(also))
        db.add(ScanVulnerability(
            scan_id=scan.id,
            url_id=scan.url_id,
            title=finding.title[:500],
            description=finding.description or finding.title,
            severity=severity,
            confidence=_normalize_confidence(finding.confidence),
            category=finding.category or "general",
            cve_id=(finding.cve_id or None),
            cwe_id=(finding.cwe_id or None),
            cvss_score=finding.cvss_score,
            affected_endpoint=(finding.affected_endpoint or None),
            evidence=evidence,
            remediation=finding.remediation,
            reference_links=list(finding.references or []),
            discovered_by=tool,
            fingerprint=storage.fingerprint(
                finding.title, finding.category, finding.affected_endpoint or "", severity
            ),
            risk_score=_FINDING_RISK.get(severity, 0.0),
        ))

    risk_score = compute_risk_score(severity_counts)
    grade = grade_for_score(risk_score)

    scan.total_findings = len(deduped)
    scan.critical_count = severity_counts["Critical"]
    scan.high_count = severity_counts["High"]
    scan.medium_count = severity_counts["Medium"]
    scan.low_count = severity_counts["Low"]
    scan.informational_count = severity_counts["Informational"]
    scan.overall_risk_score = risk_score
    scan.security_grade = grade
    scan.tools_executed = executed
    scan.tools_failed = failed
    scan.tools_unavailable = unavailable
    scan.completed_at = now

    if not executed:
        scan.scan_status = STATUS_FAILED
        scan.error_message = scan.error_message or (
            "No scanning engine produced results (all failed or were unavailable)."
        )
    elif failed or unavailable:
        scan.scan_status = STATUS_COMPLETED_WITH_ERRORS
    else:
        scan.scan_status = STATUS_COMPLETED

    url_row.scan_status = scan.scan_status
    url_row.overall_risk_score = risk_score
    url_row.security_grade = grade
    url_row.total_scans = (url_row.total_scans or 0) + 1
    url_row.last_scanned_at = now

    db.commit()

    # Reports are generated after the findings are committed so the report
    # generator reads the complete, consistent result set.
    report_generator.generate_all_reports(db, scan)
    db.commit()


def _mark_cancelled(scan_id: int) -> None:
    db = SessionLocal()
    try:
        scan = db.query(URLScan).filter(URLScan.id == scan_id).first()
        if scan is not None and scan.scan_status not in _TERMINAL_STATUSES:
            scan.scan_status = STATUS_CANCELLED
            scan.completed_at = datetime.now(timezone.utc)
            url_row = db.query(ScannedURL).filter(ScannedURL.id == scan.url_id).first()
            if url_row is not None:
                url_row.scan_status = STATUS_CANCELLED
            db.commit()
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _dedupe_findings(
    collected: List[Tuple[str, NormalizedFinding]]
) -> List[Tuple[str, NormalizedFinding, List[str]]]:
    """Collapse findings that share a fingerprint; record the extra reporters."""
    index: Dict[str, int] = {}
    out: List[Tuple[str, NormalizedFinding, List[str]]] = []
    for tool, finding in collected:
        fp = storage.fingerprint(
            finding.title, finding.category, finding.affected_endpoint or "",
            _normalize_severity(finding.severity),
        )
        if fp in index:
            out[index[fp]][2].append(tool)
            continue
        index[fp] = len(out)
        out.append((tool, finding, []))
    return out


def _normalize_severity(value: Any) -> str:
    return _SEVERITY_ALIASES.get(str(value or "").strip().lower(), "Low")


def _normalize_confidence(value: Any) -> str:
    return _CONFIDENCE_ALIASES.get(str(value or "").strip().lower(), "Medium")


def _tool_version(tool_name: str) -> Optional[str]:
    scanner = SCANNERS.get(tool_name)
    if scanner is None or not hasattr(scanner, "version"):
        return None
    try:
        return scanner.version()
    except Exception:
        return None

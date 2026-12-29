"""
Scans router — POST /scans, GET /scans, GET /scans/{id}, GET /scans/{id}/results, POST /scans/{id}/cancel
"""

import ipaddress
import socket
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db, SessionLocal
from ..models import (
    ScanJob, ScanResult, User, Asset, Service, Finding, SecurityEvent, APIKey,
    ThreatIndicator,
)
from ..schemas import ScanRequest, ScanJobOut, ScanResultOut
from ..auth import get_current_user
from ..security.rbac import require_operator, require_viewer
from ..security.target_validation import sanitize_and_validate_target
from ..services.scanner import dispatch_scan
from ..services.crypto import decrypt_api_key
from ..detection.engine import DetectionEngine
from ..risk.engine import RiskEngine
from ..correlation.engine import CorrelationEngine
from ..learning.engine import AdaptiveThreatLearner
from ..utils.audit import log_audit_event

router = APIRouter(prefix="/scans", tags=["Scans"])


def _resolve_target_ip(target: str) -> str:
    """Resolve hostname to IP address, returning target itself if already an IP or unresolvable."""
    try:
        return socket.gethostbyname(target)
    except Exception:
        return target


def _indicator_type(value: str) -> str:
    """Classify an observed indicator value as an ip or domain IOC."""
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        return "domain"


# Threat severity -> IOC verdict. Verdicts only ever escalate, never downgrade.
_VERDICT_BY_SEVERITY = {
    "critical": "malicious",
    "high": "malicious",
    "medium": "suspicious",
    "low": "harmless",
    "info": "unknown",
}
_VERDICT_RANK = {"unknown": 0, "harmless": 1, "suspicious": 2, "malicious": 3}


def _upsert_threat_indicator(
    db: Session,
    indicator_value: str,
    severity: str,
    risk_score: float,
    evidence: Dict[str, Any],
) -> None:
    """Record or refresh the IOC observed by a scan (provider='local')."""
    verdict = _VERDICT_BY_SEVERITY.get((severity or "").lower(), "unknown")
    confidence = max(0.0, min(1.0, float(risk_score or 0.0) / 100.0))

    existing = (
        db.query(ThreatIndicator)
        .filter(ThreatIndicator.indicator_value == indicator_value)
        .first()
    )
    if existing is None:
        db.add(
            ThreatIndicator(
                indicator_value=indicator_value,
                indicator_type=_indicator_type(indicator_value),
                provider="local",
                verdict=verdict,
                confidence=confidence,
                raw_evidence={"observations": 1, "last": evidence},
            )
        )
        return

    if _VERDICT_RANK.get(verdict, 0) > _VERDICT_RANK.get(existing.verdict, 0):
        existing.verdict = verdict
    existing.confidence = max(existing.confidence or 0.0, confidence)
    ev = dict(existing.raw_evidence or {})
    ev["observations"] = int(ev.get("observations", 0)) + 1
    ev["last"] = evidence
    existing.raw_evidence = ev


def _persist_scan_intelligence(
    db: Session,
    job: ScanJob,
    scan_res: ScanResult,
    result_dict: Dict[str, Any],
    target: str,
) -> None:
    """Upsert Asset/Services, persist Findings with Risk Scores, log SecurityEvent, and correlate Incidents."""
    parsed = result_dict.get("parsed_result") or {}
    raw_findings = result_dict.get("findings") or []

    # 1. Upsert Asset
    ip_addr = _resolve_target_ip(target)
    hostname = target if ip_addr != target else None
    asset = db.query(Asset).filter(Asset.ip_address == ip_addr).first()
    now = datetime.now(timezone.utc)
    if not asset:
        asset = Asset(
            ip_address=ip_addr,
            hostname=hostname,
            operating_system=parsed.get("os"),
            risk_score=float(scan_res.threat_score or 0.0),
            first_seen=now,
            last_seen=now,
        )
        db.add(asset)
        db.flush()
    else:
        asset.last_seen = now
        if hostname and not asset.hostname:
            asset.hostname = hostname
        if parsed.get("os") and not asset.operating_system:
            asset.operating_system = parsed.get("os")

    # 2. Upsert Services from open_ports
    for port_entry in parsed.get("open_ports", []):
        port_num = port_entry.get("port")
        if not port_num:
            continue
        protocol = port_entry.get("protocol", "tcp")
        service = (
            db.query(Service)
            .filter(Service.asset_id == asset.id, Service.port == port_num, Service.protocol == protocol)
            .first()
        )
        if not service:
            service = Service(
                asset_id=asset.id,
                port=port_num,
                protocol=protocol,
                service_name=port_entry.get("service"),
                banner=port_entry.get("banner"),
                state=port_entry.get("state", "open"),
                last_scanned=now,
            )
            db.add(service)
        else:
            service.last_scanned = now
            if port_entry.get("banner"):
                service.banner = port_entry.get("banner")
            if port_entry.get("service"):
                service.service_name = port_entry.get("service")

    # 3. Persist NormalizedFindings with RiskEngine scoring
    created_findings: List[Finding] = []
    for f_data in raw_findings:
        sev = f_data.get("severity", "Low")
        conf = f_data.get("confidence", "Medium")
        cvss = float(f_data.get("cvss_score") or 0.0)
        risk_bd = RiskEngine.calculate_finding_risk(
            severity=sev,
            confidence=conf,
            cvss_score=cvss,
            asset_criticality=asset.criticality or "medium",
        )
        finding = Finding(
            title=f_data.get("title", "Security Finding"),
            description=f_data.get("description", ""),
            severity=sev,
            confidence=conf,
            category=f_data.get("category", "general"),
            mitre_tactic=f_data.get("mitre_tactic"),
            mitre_technique_id=f_data.get("mitre_technique_id"),
            mitre_technique_name=f_data.get("mitre_technique_name"),
            risk_score=risk_bd.total_score,
            evidence=f_data.get("evidence") or {},
            remediation=f_data.get("remediation"),
            scan_result_id=scan_res.id,
            asset_id=asset.id,
        )
        db.add(finding)
        created_findings.append(finding)

    # 4. Run DetectionEngine rules
    rule_findings = DetectionEngine(db).evaluate_scan_result(scan_res.id, parsed, target)
    for rf in rule_findings:
        rf.asset_id = asset.id
        created_findings.append(rf)

    # 4.5 Adaptive learning — remember this attacker and escalate repeat offenders
    actor = AdaptiveThreatLearner.learn(
        db,
        identifier=ip_addr,
        tool=job.tool,
        findings=created_findings,
        identifier_type="domain" if hostname else "ip",
    )
    escalation_bonus = AdaptiveThreatLearner.escalation_bonus(actor)
    if escalation_bonus > 0 and created_findings:
        for f in created_findings:
            f.risk_score = min((f.risk_score or 0.0) + escalation_bonus, 100.0)
            evidence = dict(f.evidence or {})
            evidence["repeat_attacker"] = True
            evidence["attack_count"] = actor.attack_count
            evidence["threat_actor_level"] = actor.threat_level
            f.evidence = evidence

    # Update Asset risk_score
    if created_findings:
        max_finding_risk = max(f.risk_score for f in created_findings)
        asset.risk_score = max(asset.risk_score or 0.0, max_finding_risk)

        # 5. Record SecurityEvent & run CorrelationEngine
        top_finding = max(created_findings, key=lambda f: f.risk_score)

        # 5b. Record the observed indicator (IOC) so it is queryable & streamed
        _upsert_threat_indicator(
            db,
            indicator_value=ip_addr,
            severity=top_finding.severity,
            risk_score=top_finding.risk_score or 0.0,
            evidence={
                "scan_job_id": job.id,
                "tool": job.tool,
                "target": target,
                "top_finding": top_finding.title,
                "mitre_technique_id": top_finding.mitre_technique_id,
                "attack_count": actor.attack_count,
                "threat_level": actor.threat_level,
            },
        )

        sec_event = SecurityEvent(
            event_type=f"SCAN_{job.tool.upper()}_FINDING",
            destination_ip=ip_addr,
            severity=top_finding.severity,
            description=f"{job.tool.upper()} scan on {target} detected {len(created_findings)} finding(s): {top_finding.title}",
            raw_event={
                "scan_job_id": job.id,
                "finding_count": len(created_findings),
                "threat_actor": {
                    "identifier": actor.identifier,
                    "attack_count": actor.attack_count,
                    "threat_level": actor.threat_level,
                    "is_known_attacker": actor.is_known_attacker,
                },
            },
            mitre_technique_id=top_finding.mitre_technique_id,
        )
        db.add(sec_event)
        db.commit()
        CorrelationEngine(db).correlate_events_for_ip(ip_addr)
    else:
        db.commit()


def _scan_log_path(job_id: int) -> Path:
    """Filesystem path of the live console log for a scan job."""
    base = Path(settings.ARTIFACT_DIR)
    if not base.is_absolute():
        base = settings.PROJECT_ROOT / base
    return base / "scans" / str(job_id) / "run.log"


def _scan_log(job_id: int, text: str) -> None:
    """Append a line to the running console log (streamed live to the UI).

    Logging must never break a scan, so all failures are swallowed.
    """
    try:
        path = _scan_log_path(job_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    except Exception:
        pass


async def _execute_scan_job(job_id: int, target: str, tool: str, options: Optional[Dict[str, Any]] = None):
    """Execute scan in background worker task."""
    db = SessionLocal()

    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return

        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.commit()

        _scan_log(job_id, f"=== VSTD scan #{job_id} — {tool} @ {target} ===")
        _scan_log(job_id, f"[vstd] Target '{target}' validated against SSRF policy.")

        scan_options = dict(options or {})
        if tool.lower() == "virustotal" and "api_key" not in scan_options:
            saved_key = (
                db.query(APIKey)
                .filter(APIKey.user_id == job.user_id, APIKey.service == "virustotal")
                .order_by(APIKey.created_at.desc())
                .first()
            )
            if saved_key:
                try:
                    scan_options["api_key"] = decrypt_api_key(saved_key.encrypted_key)
                except Exception:
                    pass

        _scan_log(job_id, f"[vstd] Loading engine '{tool}' and executing scan ...")
        start_t = datetime.now(timezone.utc)
        result_dict = await dispatch_scan(tool, target, scan_options)
        end_t = datetime.now(timezone.utc)
        duration = (end_t - start_t).total_seconds()

        raw = (result_dict.get("raw_output") or "").rstrip()
        if raw:
            _scan_log(job_id, raw)

        # Save result
        scan_res = ScanResult(
            scan_job_id=job.id,
            raw_output=result_dict.get("raw_output"),
            parsed_result=result_dict.get("parsed_result"),
            threat_score=result_dict.get("threat_score", 0.0),
            risk_level=result_dict.get("risk_level", "Low"),
            duration_seconds=duration,
        )
        db.add(scan_res)
        db.flush()

        _persist_scan_intelligence(db, job, scan_res, result_dict, target)

        job.status = "completed"
        job.progress = 100.0
        job.completed_at = end_t
        db.commit()

        finding_count = len(result_dict.get("findings") or [])
        _scan_log(
            job_id,
            f"[vstd] {finding_count} finding(s) · risk={scan_res.risk_level} "
            f"({scan_res.threat_score}/100) · completed in {duration:.2f}s.",
        )

        log_audit_event(
            db,
            "SCAN_COMPLETED",
            user_id=job.user_id,
            resource="scan_job",
            resource_id=str(job.id),
            details={"target": target, "tool": tool, "threat_score": scan_res.threat_score},
        )

    except Exception as e:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if job:
            job.status = "failed"
            job.error_message = str(e)
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
        _scan_log(job_id, f"[vstd] FAILED: {e}")
    finally:
        db.close()


@router.post("", response_model=ScanJobOut, status_code=201)
async def create_scan_job(
    req: ScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
):
    """Start an async scan job (Operator+). Validates target against SSRF."""
    try:
        target = sanitize_and_validate_target(req.target, db=db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    job = ScanJob(
        target=target,
        tool=req.tool,
        options=req.options or {},
        user_id=current_user.id,
        status="queued",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    log_audit_event(
        db,
        "SCAN_STARTED",
        user_id=current_user.id,
        user_email=current_user.email,
        resource="scan_job",
        resource_id=str(job.id),
        details={"target": target, "tool": req.tool},
    )

    background_tasks.add_task(_execute_scan_job, job.id, target, req.tool, req.options or {})

    return job


@router.get("", response_model=List[ScanJobOut])
def list_scan_jobs(
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List scan history."""
    return (
        db.query(ScanJob)
        .filter(ScanJob.user_id == current_user.id)
        .order_by(ScanJob.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get("/{job_id}", response_model=ScanJobOut)
def get_scan_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get scan job status and details."""
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.user_id == current_user.id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return job


@router.get("/{job_id}/results", response_model=ScanResultOut)
def get_scan_job_results(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get parsed and raw scan results for a completed scan job."""
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.user_id == current_user.id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")

    result = (
        db.query(ScanResult)
        .filter(ScanResult.scan_job_id == job_id)
        .order_by(ScanResult.created_at.desc())
        .first()
    )
    if not result:
        raise HTTPException(status_code=404, detail="Scan results not yet available")
    return result


@router.get("/{job_id}/log")
def stream_scan_job_log(
    job_id: int,
    offset: int = 0,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Return the console log produced so far, from character ``offset`` onward.

    Client polls this with the returned ``offset`` to stream live scan output.
    """
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.user_id == current_user.id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")

    text = ""
    path = _scan_log_path(job_id)
    try:
        if path.exists():
            text = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        text = ""

    offset = max(0, offset)
    return {
        "job_id": job_id,
        "status": job.status,
        "chunk": text[offset:],
        "offset": len(text),
        "done": job.status in ("completed", "failed", "cancelled"),
    }


@router.post("/{job_id}/cancel", status_code=200)
def cancel_scan_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
):
    """Cancel a queued or running scan job."""
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.user_id == current_user.id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")

    if job.status in ["completed", "failed", "cancelled"]:
        raise HTTPException(status_code=400, detail=f"Cannot cancel scan in status '{job.status}'")

    job.status = "cancelled"
    job.completed_at = datetime.now(timezone.utc)
    db.commit()
    return {"message": "Scan job cancelled successfully"}

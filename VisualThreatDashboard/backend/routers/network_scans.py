"""
Authorized network scanning router.

    GET  /network-scans/status          -> worker state, scope & configuration
    POST /network-scans/run             -> trigger an authorized cycle (Operator+)
    GET  /network-scans/runs            -> recent scan cycles
    GET  /network-scans/runs/{run_id}   -> one cycle + its prioritised findings
    GET  /network-scans/findings        -> findings raised by network scans

Active scanning is authorization-gated: the target set is the operator-defined
allowlist and every manual run must carry an explicit acknowledgement, which is
recorded in the audit log.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import Finding, NetworkScanRun, User, Asset, Service
from ..schemas import FindingOut
from ..scanners.network_discovery import authorized_networks
from ..security.rbac import require_operator, require_viewer
from ..services.gemini_analyst import GeminiRiskAnalyst
from ..utils.audit import log_audit_event
from ..workers.network_scan_worker import network_scan_worker

router = APIRouter(prefix="/network-scans", tags=["Network Scans"])


class NetworkScanRunRequest(BaseModel):
    acknowledge_authorization: bool = Field(
        False,
        description=(
            "Acknowledgement that the operator is authorized to scan the "
            "configured target scope (NETWORK_SCAN_TARGET_ALLOWLIST)."
        ),
    )


def _run_to_dict(run: NetworkScanRun) -> Dict[str, Any]:
    return {
        "id": run.id,
        "status": run.status,
        "trigger": run.trigger,
        "subnets": run.subnets or [],
        "hosts_discovered": run.hosts_discovered,
        "hosts_scanned": run.hosts_scanned,
        "services_found": run.services_found,
        "findings_count": run.findings_count,
        "new_findings_count": run.new_findings_count,
        "severity_counts": run.severity_counts or {},
        "risk_score": run.risk_score,
        "ai_enabled": run.ai_enabled,
        "ai_status": run.ai_status,
        "ai_model": run.ai_model,
        "ai_summary": run.ai_summary,
        "ai_prioritization": run.ai_prioritization or [],
        "error_message": run.error_message,
        "started_at": run.started_at,
        "completed_at": run.completed_at,
        "duration_seconds": run.duration_seconds,
    }


def _network_findings(db: Session, run_id: Optional[int] = None, limit: int = 200) -> List[Finding]:
    """Findings produced by network discovery, optionally for a single run."""
    rows = (
        db.query(Finding)
        .filter(Finding.evidence.isnot(None))
        .order_by(Finding.last_detected.desc())
        .limit(1000)
        .all()
    )
    out: List[Finding] = []
    for f in rows:
        ev = f.evidence or {}
        if ev.get("source") != "network_discovery":
            continue
        if run_id is not None and ev.get("network_scan_run_id") != run_id:
            continue
        out.append(f)
        if len(out) >= limit:
            break
    return out


@router.get("/status")
def network_scan_status(current_user: User = Depends(require_viewer)):
    """Return the worker's state, authorized scope and current configuration."""
    status = dict(network_scan_worker.status())
    status["gemini_configured"] = GeminiRiskAnalyst().configured
    status["authorized_targets"] = [str(n) for n in authorized_networks()]
    status["scope_configured"] = bool(status["authorized_targets"])
    status["settings"] = {
        "network_scan_enabled": settings.NETWORK_SCAN_ENABLED,
        "target_allowlist": settings.NETWORK_SCAN_TARGET_ALLOWLIST,
        "interval_seconds": settings.NETWORK_SCAN_INTERVAL_SECONDS,
        "max_hosts": settings.NETWORK_SCAN_MAX_HOSTS,
        "ai_assessment_enabled": settings.AI_ASSESSMENT_ENABLED,
        "gemini_model": settings.GEMINI_MODEL,
    }
    return status


@router.post("/run", status_code=202)
async def trigger_network_scan(
    payload: NetworkScanRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
):
    """Trigger an immediate scan of the authorized scope (Operator+).

    Requires an explicit authorization acknowledgement; the acknowledgement,
    operator and target scope are recorded in the audit log.
    """
    scope = [str(n) for n in authorized_networks()]
    if not payload.acknowledge_authorization:
        raise HTTPException(
            status_code=400,
            detail="Authorization acknowledgement required "
                   "(set acknowledge_authorization=true).",
        )
    if not scope:
        raise HTTPException(
            status_code=409,
            detail="No authorized scan targets are configured "
                   "(set NETWORK_SCAN_TARGET_ALLOWLIST).",
        )
    if network_scan_worker._running:
        raise HTTPException(status_code=409, detail="A scan cycle is already running.")

    log_audit_event(
        db,
        action="NETWORK_SCAN_AUTHORIZED_RUN",
        user_id=current_user.id,
        user_email=getattr(current_user, "email", None),
        resource="network_scan",
        source_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        details={"scope": scope, "acknowledged": True},
    )

    run_id = await network_scan_worker.run_once(trigger="manual")
    if run_id is None:
        raise HTTPException(status_code=500, detail="The scan cycle could not be started.")
    return {"run_id": run_id, "status": "completed", "scope": scope}


@router.get("/runs")
def list_runs(
    limit: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List recent autonomous discovery cycles, newest first."""
    runs = (
        db.query(NetworkScanRun)
        .order_by(NetworkScanRun.started_at.desc())
        .limit(limit)
        .all()
    )
    return [_run_to_dict(r) for r in runs]


@router.get("/runs/{run_id}")
def get_run(
    run_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Return one discovery cycle together with its prioritised findings."""
    run = db.query(NetworkScanRun).filter(NetworkScanRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Network scan run not found")
    findings = _network_findings(db, run_id=run_id)
    return {
        "run": _run_to_dict(run),
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "category": f.category,
                "risk_score": f.risk_score,
                "asset_id": f.asset_id,
                "remediation": f.remediation,
                "evidence": f.evidence,
            }
            for f in findings
        ],
    }


@router.get("/findings", response_model=List[FindingOut])
def list_network_findings(
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Findings raised by authorized network scans (also shown in the Vulnerability explorer)."""
    return _network_findings(db, limit=limit)


@router.get("/devices")
def list_devices(
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Devices discovered by network discovery, with their observed services."""
    assets = db.query(Asset).order_by(Asset.last_seen.desc()).limit(limit).all()
    result = []
    for a in assets:
        services = [
            {
                "port": s.port,
                "protocol": s.protocol,
                "service_name": s.service_name,
                "state": s.state,
                "banner": s.banner,
            }
            for s in db.query(Service).filter(Service.asset_id == a.id).order_by(Service.port).all()
        ]
        result.append({
            "id": a.id,
            "ip_address": a.ip_address,
            "hostname": a.hostname,
            "mac_address": a.mac_address,
            "operating_system": a.operating_system,
            "risk_score": a.risk_score,
            "criticality": a.criticality,
            "last_seen": a.last_seen,
            "open_ports": len(services),
            "services": services,
        })
    return result

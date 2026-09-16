"""
Scans router — POST /scans, GET /scans, GET /scans/{id}, POST /scans/{id}/cancel
"""

from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ScanJob, ScanResult, User
from ..schemas import ScanRequest, ScanJobOut, ScanResultOut
from ..auth import get_current_user
from ..security.rbac import require_operator, require_viewer
from ..security.target_validation import sanitize_and_validate_target
from ..services.scanner import dispatch_scan

router = APIRouter(prefix="/scans", tags=["Scans"])


async def _execute_scan_job(job_id: int, target: str, tool: str, db_url: str):
    """Execute scan in background worker task."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    eng = create_engine(db_url, pool_pre_ping=True)
    SessionFactory = sessionmaker(bind=eng)
    db = SessionFactory()

    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return

        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.commit()

        start_t = datetime.now(timezone.utc)
        result_dict = await dispatch_scan(tool, target)
        end_t = datetime.now(timezone.utc)
        duration = (end_t - start_t).total_seconds()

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

        job.status = "completed"
        job.progress = 100.0
        job.completed_at = end_t
        db.commit()

    except Exception as e:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if job:
            job.status = "failed"
            job.error_message = str(e)
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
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

    from ..database import DATABASE_URL
    background_tasks.add_task(_execute_scan_job, job.id, target, req.tool, DATABASE_URL)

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

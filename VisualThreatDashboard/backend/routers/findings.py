"""
Findings router — GET /api/v1/findings, GET /api/v1/findings/{id}
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Finding, User
from ..schemas import FindingOut
from ..auth import get_current_user
from ..security.rbac import require_viewer

router = APIRouter(prefix="/findings", tags=["Findings"])


@router.get("", response_model=List[FindingOut])
def list_findings(
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List normalized security findings with filtering."""
    query = db.query(Finding)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status_filter:
        query = query.filter(Finding.status == status_filter)

    return query.order_by(Finding.first_detected.desc()).offset(skip).limit(limit).all()


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get detailed finding details with MITRE ATT&CK and evidence."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding

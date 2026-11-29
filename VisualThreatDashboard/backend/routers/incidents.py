"""
Incidents router — POST /api/v1/incidents, GET /api/v1/incidents, PATCH /api/v1/incidents/{id}
"""

from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Incident, User
from ..schemas import IncidentCreate, IncidentUpdate, IncidentOut
from ..security.rbac import require_analyst, require_viewer

router = APIRouter(prefix="/incidents", tags=["Incidents"])


@router.post("", response_model=IncidentOut, status_code=201)
def create_incident(
    req: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Create a new security incident (Analyst+)."""
    incident = Incident(
        title=req.title,
        description=req.description,
        severity=req.severity,
        affected_assets=req.affected_assets or [],
        techniques=req.techniques or [],
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@router.get("", response_model=List[IncidentOut])
def list_incidents(
    status_filter: Optional[str] = None,
    severity: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List security incidents."""
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if severity:
        query = query.filter(Incident.severity == severity)

    return query.order_by(Incident.created_at.desc()).offset(skip).limit(limit).all()


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get single incident detail."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: int,
    req: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Update incident status, assignment, or notes (Analyst+)."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if req.status:
        incident.status = req.status
        if req.status in ["resolved", "closed"]:
            incident.closed_at = datetime.now(timezone.utc)
    if req.assigned_to is not None:
        incident.assigned_to = req.assigned_to
    if req.analyst_notes is not None:
        incident.analyst_notes = req.analyst_notes
    if req.recommended_actions is not None:
        incident.recommended_actions = req.recommended_actions

    db.commit()
    db.refresh(incident)
    return incident

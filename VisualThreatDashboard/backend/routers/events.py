"""
Events router — GET /api/v1/events
"""

from typing import List, Optional
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import SecurityEvent, User
from ..schemas import SecurityEventOut
from ..security.rbac import require_viewer

router = APIRouter(prefix="/events", tags=["Security Events"])


@router.get("", response_model=List[SecurityEventOut])
def list_security_events(
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List security event stream."""
    query = db.query(SecurityEvent)
    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)

    return query.order_by(SecurityEvent.timestamp.desc()).offset(skip).limit(limit).all()

"""
Threat Actors router — exposes the learned memory of previous attackers.

GET /api/v1/threat-actors            — list learned actors (repeat offenders first)
GET /api/v1/threat-actors/{actor_id} — single actor profile
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ThreatActor, User
from ..schemas import ThreatActorOut
from ..security.rbac import require_viewer

router = APIRouter(prefix="/threat-actors", tags=["Threat Actors"])


@router.get("", response_model=List[ThreatActorOut])
def list_threat_actors(
    known_only: bool = False,
    min_attacks: Optional[int] = None,
    threat_level: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List learned attackers, most dangerous/repeat offenders first."""
    query = db.query(ThreatActor)
    if known_only:
        query = query.filter(ThreatActor.is_known_attacker == True)
    if min_attacks is not None:
        query = query.filter(ThreatActor.attack_count >= min_attacks)
    if threat_level:
        query = query.filter(ThreatActor.threat_level == threat_level)

    return (
        query.order_by(ThreatActor.attack_count.desc(), ThreatActor.last_seen.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get("/{actor_id}", response_model=ThreatActorOut)
def get_threat_actor(
    actor_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get a single learned attacker profile."""
    actor = db.query(ThreatActor).filter(ThreatActor.id == actor_id).first()
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor not found")
    return actor

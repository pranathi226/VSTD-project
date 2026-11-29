"""
Threat Indicators router — exposes the IOC store and live-feed source health.

GET  /api/v1/threat-indicators            — list observed indicators
GET  /api/v1/threat-indicators/sources    — health / sync state of every source
POST /api/v1/threat-indicators/sync       — force an immediate sync cycle
GET  /api/v1/threat-indicators/{id}       — single indicator
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import ThreatIndicator, ThreatFeedSource, User
from ..schemas import (
    ThreatIndicatorOut,
    ThreatFeedSourceOut,
    ThreatFeedSyncOut,
)
from ..security.rbac import require_viewer, require_operator
from ..threat_intel import SOURCES, ingest_all, ensure_source_rows

router = APIRouter(prefix="/threat-indicators", tags=["Threat Intelligence"])


@router.get("", response_model=List[ThreatIndicatorOut])
def list_threat_indicators(
    verdict: Optional[str] = None,
    indicator_type: Optional[str] = None,
    provider: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List observed indicators, most recently updated first."""
    query = db.query(ThreatIndicator)
    if verdict:
        query = query.filter(ThreatIndicator.verdict == verdict)
    if indicator_type:
        query = query.filter(ThreatIndicator.indicator_type == indicator_type)
    if provider:
        query = query.filter(ThreatIndicator.provider == provider)

    return (
        query.order_by(ThreatIndicator.last_updated.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get("/sources", response_model=List[ThreatFeedSourceOut])
def list_feed_sources(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Health, integrity digest and sync counters for every configured source."""
    rows = ensure_source_rows(db)
    return list(rows.values())


@router.post("/sync", response_model=ThreatFeedSyncOut)
def sync_threat_indicators(
    source: Optional[str] = Query(
        default=None, description="Sync a single source by name (default: all enabled)."
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
):
    """Force an immediate sync cycle (Operator+). Ignores the polling interval."""
    if source is not None and source not in SOURCES:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown source '{source}'. Available: {sorted(SOURCES)}",
        )

    names = [source] if source else settings.THREAT_FEED_SOURCES
    outcome = ingest_all(db, names)
    return {
        "new_indicators": len(outcome["new_indicators"]),
        "results": [r.to_dict() for r in outcome["results"]],
    }


@router.get("/{indicator_id}", response_model=ThreatIndicatorOut)
def get_threat_indicator(
    indicator_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get a single stored indicator."""
    indicator = db.query(ThreatIndicator).filter(ThreatIndicator.id == indicator_id).first()
    if not indicator:
        raise HTTPException(status_code=404, detail="Threat indicator not found")
    return indicator

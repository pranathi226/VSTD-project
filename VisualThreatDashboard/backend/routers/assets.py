"""
Assets router — GET /api/v1/assets, GET /api/v1/assets/{id}
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Asset, User
from ..schemas import AssetOut, APIResponse
from ..auth import get_current_user
from ..security.rbac import require_viewer

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.get("", response_model=List[AssetOut])
def list_assets(
    skip: int = 0,
    limit: int = 50,
    ip: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """List inventoried assets with pagination and filtering."""
    query = db.query(Asset)
    if ip:
        query = query.filter(Asset.ip_address.like(f"%{ip}%"))

    return query.order_by(Asset.last_seen.desc()).offset(skip).limit(limit).all()


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_viewer),
):
    """Get detailed asset info including discovered services."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset

"""
Incident management Pydantic schemas.
"""

from typing import Optional, List, Dict, Any
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class IncidentCreate(BaseModel):
    title: str
    description: str
    severity: str
    affected_assets: Optional[List[str]] = []
    techniques: Optional[List[str]] = []


class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    analyst_notes: Optional[str] = None
    recommended_actions: Optional[str] = None


class IncidentOut(BaseModel):
    id: int
    title: str
    description: str
    severity: str
    status: str
    assigned_to: Optional[str] = None
    affected_assets: List[str]
    techniques: List[str]
    evidence: Dict[str, Any]
    analyst_notes: Optional[str] = None
    recommended_actions: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)

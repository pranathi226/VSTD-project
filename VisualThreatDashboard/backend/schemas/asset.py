"""
Asset and Service Pydantic schemas.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class ServiceOut(BaseModel):
    id: int
    port: int
    protocol: str
    service_name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    state: str
    last_scanned: datetime

    model_config = ConfigDict(from_attributes=True)


class AssetOut(BaseModel):
    id: int
    ip_address: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    operating_system: Optional[str] = None
    risk_score: float
    criticality: str
    first_seen: datetime
    last_seen: datetime
    services: List[ServiceOut] = []

    model_config = ConfigDict(from_attributes=True)

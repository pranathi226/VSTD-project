"""
AuditLog and DetectionRule schemas.
"""

from typing import Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class AuditLogOut(BaseModel):
    id: int
    user_id: Optional[int] = None
    user_email: Optional[str] = None
    action: str
    resource: Optional[str] = None
    resource_id: Optional[str] = None
    source_ip: Optional[str] = None
    success: bool
    request_id: Optional[str] = None
    details: Dict[str, Any]
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)


class DetectionRuleOut(BaseModel):
    id: int
    rule_id: str
    name: str
    description: Optional[str] = None
    severity: str
    mitre_technique: Optional[str] = None
    is_enabled: bool
    condition_config: Dict[str, Any]

    model_config = ConfigDict(from_attributes=True)

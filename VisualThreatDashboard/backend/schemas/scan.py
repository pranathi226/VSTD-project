"""
Scan request and result Pydantic schemas.
"""

from typing import Optional, Dict, Any, List
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    tool: str = Field("custom", description="nmap, zap, virustotal, custom, dns, tls, port, host")
    options: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ScanJobOut(BaseModel):
    id: int
    target: str
    tool: str
    options: Dict[str, Any]
    status: str
    progress: float
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class ScanResultOut(BaseModel):
    id: int
    scan_job_id: int
    raw_output: Optional[str] = None
    parsed_result: Optional[Dict[str, Any]] = None
    threat_score: float
    risk_level: str
    duration_seconds: float
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuthorizedTargetCreate(BaseModel):
    target_expression: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    owner: Optional[str] = None
    allowed_scanners: Optional[List[str]] = Field(default_factory=list)


class AuthorizedTargetOut(BaseModel):
    id: int
    target_expression: str
    description: Optional[str] = None
    owner: Optional[str] = None
    is_active: bool
    allowed_scanners: List[str]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

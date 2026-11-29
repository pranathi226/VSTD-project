"""
Finding, Vulnerability, and SecurityEvent schemas.
"""

from typing import Optional, Dict, Any, List
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class VulnerabilityOut(BaseModel):
    id: int
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    affected_service: Optional[str] = None
    affected_port: Optional[int] = None
    is_potential: bool

    model_config = ConfigDict(from_attributes=True)


class FindingOut(BaseModel):
    id: int
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    risk_score: float
    evidence: Dict[str, Any]
    remediation: Optional[str] = None
    status: str
    asset_id: Optional[int] = None
    scan_result_id: Optional[int] = None
    first_detected: datetime
    last_detected: datetime
    vulnerabilities: List[VulnerabilityOut] = []

    model_config = ConfigDict(from_attributes=True)


class SecurityEventOut(BaseModel):
    id: int
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    severity: str
    description: str
    mitre_technique_id: Optional[str] = None
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)

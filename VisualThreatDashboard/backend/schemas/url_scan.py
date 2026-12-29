"""Pydantic schemas for the URL Security Scanner API."""

from datetime import datetime
from typing import Optional, Dict, Any, List

from pydantic import BaseModel, Field, ConfigDict


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    scan_type: str = Field("passive", description="passive or active")
    authorized: bool = Field(
        False,
        description="Acknowledgement that the operator is authorised to actively test the target.",
    )
    tools: Optional[List[str]] = Field(
        default=None, description="Optional subset of tool identifiers to run."
    )
    options: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ScannedURLOut(BaseModel):
    id: int
    original_url: str
    normalized_url: str
    domain: str
    ip_address: Optional[str] = None
    scan_status: str
    overall_risk_score: float
    security_grade: str
    total_scans: int
    created_at: datetime
    last_scanned_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ScannedURLRow(ScannedURLOut):
    """URL inventory row enriched with aggregate counts."""
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    latest_scan_id: Optional[int] = None


class URLScanOut(BaseModel):
    id: int
    url_id: int
    scan_type: str
    scan_status: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    execution_duration: float
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    informational_count: int
    overall_risk_score: float
    security_grade: str
    authorized: bool
    scope_notes: Optional[str] = None
    tools_executed: List[str] = Field(default_factory=list)
    tools_failed: List[str] = Field(default_factory=list)
    tools_unavailable: List[str] = Field(default_factory=list)
    error_message: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanToolResultOut(BaseModel):
    id: int
    scan_id: int
    tool_name: str
    tool_version: Optional[str] = None
    execution_status: str
    raw_output_location: Optional[str] = None
    parsed_output: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    execution_time: float
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanVulnerabilityOut(BaseModel):
    id: int
    scan_id: int
    url_id: int
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    affected_endpoint: Optional[str] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)
    remediation: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    discovered_by: str
    risk_score: float
    discovered_at: datetime

    model_config = ConfigDict(from_attributes=True)


class GeneratedReportOut(BaseModel):
    id: int
    scan_id: int
    report_format: str
    report_location: str
    file_size: int
    generated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanSubmitResponse(BaseModel):
    scan_id: int
    url_id: int
    status: str
    message: str


class DashboardSummary(BaseModel):
    total_urls: int
    total_scans: int
    completed_scans: int
    running_scans: int
    failed_scans: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    informational_count: int
    overall_security_score: float
    average_grade: str

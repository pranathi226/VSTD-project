"""
BaseScanner abstract interface and result normalization schemas.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class NormalizedFinding(BaseModel):
    title: str
    description: str
    severity: str = "Low"  # Informational, Low, Medium, High, Critical
    confidence: str = "Medium"  # Informational, Low, Medium, High, Confirmed
    category: str = "general"
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    affected_endpoint: Optional[str] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)
    remediation: Optional[str] = None
    references: List[str] = Field(default_factory=list)


class ScannerOutput(BaseModel):
    scanner_name: str
    target: str
    status: str = "completed"  # completed, failed, error
    raw_output: str = ""
    parsed_result: Dict[str, Any] = Field(default_factory=dict)
    findings: List[NormalizedFinding] = Field(default_factory=list)
    threat_score: float = 0.0
    risk_level: str = "Low"  # Informational, Low, Medium, High, Critical
    duration_seconds: float = 0.0
    error_message: Optional[str] = None


class BaseScanner(ABC):
    """Abstract base class for all scanner modules."""

    name: str = "base"
    description: str = "Base scanner interface"

    @abstractmethod
    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        """Execute scan against the given authorized target and return normalized output."""
        pass

"""
ORM Models package — all SQLAlchemy models for the VSTD platform.

Re-exports every model for convenient importing:
    from backend.models import User, Asset, ScanJob, ...
"""

from .user import User, UserRole
from .asset import Asset, Service
from .scan import ScanJob, ScanResult, AuthorizedTarget
from .finding import Finding, Vulnerability, SecurityEvent
from .incident import Incident, IncidentEvent
from .threat_intel import ThreatIndicator
from .threat_feed import ThreatFeedSource
from .threat_actor import ThreatActor
from .audit import AuditLog, DetectionRule
from .api_key import APIKey, Tool
from .network_scan import NetworkScanRun
from .url_security import (
    ScannedURL,
    URLScan,
    ScanToolResult,
    ScanVulnerability,
    GeneratedReport,
)

__all__ = [
    "User",
    "UserRole",
    "Asset",
    "Service",
    "ScanJob",
    "ScanResult",
    "AuthorizedTarget",
    "Finding",
    "Vulnerability",
    "SecurityEvent",
    "Incident",
    "IncidentEvent",
    "ThreatIndicator",
    "ThreatFeedSource",
    "ThreatActor",
    "AuditLog",
    "DetectionRule",
    "APIKey",
    "Tool",
    "NetworkScanRun",
    "ScannedURL",
    "URLScan",
    "ScanToolResult",
    "ScanVulnerability",
    "GeneratedReport",
]

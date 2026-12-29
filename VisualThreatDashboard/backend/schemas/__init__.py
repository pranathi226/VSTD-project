"""
Pydantic schemas package for API request / response validation.
"""

from .common import APIResponse, APIErrorResponse, PaginatedResponse, ErrorDetail, MetaData
from .auth import UserRegister, UserLogin, UserOut, TokenOut, RefreshTokenRequest
from .scan import ScanRequest, ScanJobOut, ScanResultOut, AuthorizedTargetCreate, AuthorizedTargetOut
from .asset import AssetOut, ServiceOut
from .finding import FindingOut, VulnerabilityOut, SecurityEventOut
from .threat_actor import ThreatActorOut
from .threat_intel import (
    ThreatIndicatorOut,
    ThreatFeedSourceOut,
    ThreatFeedSyncResultOut,
    ThreatFeedSyncOut,
)
from .incident import IncidentCreate, IncidentUpdate, IncidentOut
from .audit import AuditLogOut, DetectionRuleOut
from .api_key import APIKeyCreate, APIKeyOut, ToolOut
from .url_scan import (
    URLScanRequest,
    ScannedURLOut,
    ScannedURLRow,
    URLScanOut,
    ScanToolResultOut,
    ScanVulnerabilityOut,
    GeneratedReportOut,
    ScanSubmitResponse,
    DashboardSummary,
)

__all__ = [
    "APIResponse",
    "APIErrorResponse",
    "PaginatedResponse",
    "ErrorDetail",
    "MetaData",
    "UserRegister",
    "UserLogin",
    "UserOut",
    "TokenOut",
    "RefreshTokenRequest",
    "ScanRequest",
    "ScanJobOut",
    "ScanResultOut",
    "AuthorizedTargetCreate",
    "AuthorizedTargetOut",
    "AssetOut",
    "ServiceOut",
    "FindingOut",
    "VulnerabilityOut",
    "SecurityEventOut",
    "ThreatActorOut",
    "ThreatIndicatorOut",
    "ThreatFeedSourceOut",
    "ThreatFeedSyncResultOut",
    "ThreatFeedSyncOut",
    "IncidentCreate",
    "IncidentUpdate",
    "IncidentOut",
    "AuditLogOut",
    "DetectionRuleOut",
    "APIKeyCreate",
    "APIKeyOut",
    "ToolOut",
    "URLScanRequest",
    "ScannedURLOut",
    "ScannedURLRow",
    "URLScanOut",
    "ScanToolResultOut",
    "ScanVulnerabilityOut",
    "GeneratedReportOut",
    "ScanSubmitResponse",
    "DashboardSummary",
]

"""
ThreatIndicator schemas — API representation of stored IOCs and feed sources.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class ThreatIndicatorOut(BaseModel):
    id: int
    indicator_value: str
    indicator_type: str
    provider: str
    verdict: str
    confidence: float
    raw_evidence: Dict[str, Any] = {}
    first_seen: datetime
    last_updated: datetime

    model_config = ConfigDict(from_attributes=True)


class ThreatFeedSourceOut(BaseModel):
    """Health / sync state of one external threat-intelligence source."""

    id: int
    name: str
    kind: str
    url: str
    enabled: bool
    last_sync_at: Optional[datetime] = None
    last_status: str
    last_latency_ms: float
    last_fetched_count: int
    last_accepted_count: int
    last_rejected_count: int
    last_error: Optional[str] = None
    last_payload_sha256: Optional[str] = None
    total_syncs: int
    total_accepted: int
    consecutive_errors: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ThreatFeedSyncResultOut(BaseModel):
    source: str
    status: str
    fetched: int
    accepted: int
    rejected: int
    created: int
    merged: int
    latency_ms: float
    error: Optional[str] = None


class ThreatFeedSyncOut(BaseModel):
    new_indicators: int
    results: List[ThreatFeedSyncResultOut]

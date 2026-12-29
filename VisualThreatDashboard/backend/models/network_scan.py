"""
Autonomous Network Discovery & Scanning models.

``NetworkScanRun`` records a single autonomous discovery/assessment cycle:
which subnets were covered, how many hosts/services were observed, the
prioritised findings produced and the AI (Gemini) assessment narrative.

Discovered devices themselves live in ``assets``/``services`` and every
vulnerability is persisted as a normal ``Finding`` so it surfaces in the
Vulnerability & Finding Prioritization section like any other detection.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, Float, DateTime, Boolean, JSON,
)

from ..database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NetworkScanRun(Base):
    """One autonomous network discovery + assessment cycle."""

    __tablename__ = "network_scan_runs"

    id = Column(Integer, primary_key=True, index=True)

    status = Column(String(20), default="running", nullable=False, index=True)  # running | completed | failed
    trigger = Column(String(20), default="auto", nullable=False)  # auto | manual

    # Local private subnets (_CIDR strings_) covered by this cycle.
    subnets = Column(JSON, default=list, nullable=False)

    hosts_discovered = Column(Integer, default=0, nullable=False)
    hosts_scanned = Column(Integer, default=0, nullable=False)
    services_found = Column(Integer, default=0, nullable=False)
    findings_count = Column(Integer, default=0, nullable=False)
    new_findings_count = Column(Integer, default=0, nullable=False)
    severity_counts = Column(JSON, default=dict, nullable=False)

    risk_score = Column(Float, default=0.0, nullable=False)

    # AI-assisted risk assessment (Gemini).
    ai_enabled = Column(Boolean, default=False, nullable=False)
    ai_status = Column(String(20), default="disabled", nullable=False)  # applied | unavailable | disabled
    ai_model = Column(String(60), nullable=True)
    ai_summary = Column(Text, nullable=True)
    ai_prioritization = Column(JSON, default=list, nullable=False)

    error_message = Column(Text, nullable=True)

    started_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Float, default=0.0, nullable=False)

    def __repr__(self) -> str:
        return (
            f"<NetworkScanRun id={self.id} status={self.status} "
            f"hosts={self.hosts_discovered} findings={self.findings_count}>"
        )

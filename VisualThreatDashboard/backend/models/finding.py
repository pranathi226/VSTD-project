"""
Finding, Vulnerability, and SecurityEvent models for security intelligence.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, Float, DateTime, Boolean, ForeignKey, JSON
)
from sqlalchemy.orm import relationship

from ..database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # Low, Medium, High, Critical, Informational
    confidence = Column(String(20), default="Medium", nullable=False)  # Confirmed, High, Medium, Low, Informational
    category = Column(String(50), nullable=False, index=True)

    # MITRE ATT&CK
    mitre_tactic = Column(String(100), nullable=True)
    mitre_technique_id = Column(String(20), nullable=True, index=True)
    mitre_technique_name = Column(String(100), nullable=True)

    # Risk & Evidence
    risk_score = Column(Float, default=0.0, nullable=False)
    evidence = Column(JSON, default={}, nullable=False)
    remediation = Column(Text, nullable=True)
    status = Column(String(20), default="open", nullable=False, index=True)  # open, investigating, remediated, false_positive

    # References
    scan_result_id = Column(Integer, ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)

    first_detected = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_detected = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan_result = relationship("ScanResult", back_populates="findings")
    asset = relationship("Asset", back_populates="findings")
    vulnerabilities = relationship("Vulnerability", back_populates="finding", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Finding id={self.id} title={self.title} severity={self.severity}>"


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    cve_id = Column(String(30), nullable=True, index=True)
    cvss_score = Column(Float, nullable=True)
    cwe_id = Column(String(30), nullable=True)
    affected_service = Column(String(100), nullable=True)
    affected_port = Column(Integer, nullable=True)
    is_potential = Column(Boolean, default=False, nullable=False)  # True if not confirmed CVE

    finding = relationship("Finding", back_populates="vulnerabilities")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(50), nullable=False, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=True)
    severity = Column(String(20), nullable=False, index=True)
    description = Column(Text, nullable=False)
    raw_event = Column(JSON, default={}, nullable=False)

    mitre_technique_id = Column(String(20), nullable=True, index=True)

    timestamp = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    def __repr__(self) -> str:
        return f"<SecurityEvent type={self.event_type} severity={self.severity}>"

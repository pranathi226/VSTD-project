"""
Scan models — ScanJob, ScanResult, and AuthorizedTarget.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, Float, DateTime, Boolean, JSON, ForeignKey
)
from sqlalchemy.orm import relationship

from ..database import Base


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, index=True)
    target = Column(String(255), nullable=False, index=True)
    tool = Column(String(50), nullable=False, index=True)
    options = Column(JSON, default={}, nullable=False)
    status = Column(String(20), default="queued", nullable=False, index=True)  # queued, running, completed, failed, cancelled
    progress = Column(Float, default=0.0, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)

    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    user = relationship("User", back_populates="scan_jobs")

    results = relationship(
        "ScanResult", back_populates="scan_job", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<ScanJob id={self.id} target={self.target} tool={self.tool} status={self.status}>"


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_job_id = Column(Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False)
    raw_output = Column(Text, nullable=True)
    parsed_result = Column(JSON, nullable=True)
    threat_score = Column(Float, default=0.0, nullable=False)
    risk_level = Column(String(20), default="Low", nullable=False)
    duration_seconds = Column(Float, default=0.0, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan_job = relationship("ScanJob", back_populates="results")
    findings = relationship(
        "Finding", back_populates="scan_result", cascade="all, delete-orphan"
    )


class AuthorizedTarget(Base):
    __tablename__ = "authorized_targets"

    id = Column(Integer, primary_key=True, index=True)
    target_expression = Column(String(255), nullable=False, unique=True, index=True)  # IP, hostname, or CIDR
    description = Column(String(255), nullable=True)
    owner = Column(String(100), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    allowed_scanners = Column(JSON, default=[], nullable=False)  # empty list = all scanners allowed

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=True)

    def __repr__(self) -> str:
        return f"<AuthorizedTarget expression={self.target_expression} active={self.is_active}>"

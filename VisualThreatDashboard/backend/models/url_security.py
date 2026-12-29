"""
URL Security Scanner models.

Persistent storage for the multi-tool URL assessment platform:

    ScannedURL        -> every submitted URL (one row per unique normalized URL)
    URLScan           -> a single scan execution (many per URL, never overwritten)
    ScanToolResult    -> per-tool raw/parsed output for a scan
    ScanVulnerability -> normalized, de-duplicated findings for a scan
    GeneratedReport   -> exported PDF / JSON / HTML artifacts
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, Float, DateTime, Boolean, JSON, ForeignKey, Index,
)
from sqlalchemy.orm import relationship

from ..database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScannedURL(Base):
    """A unique submitted URL and its latest aggregate security posture."""

    __tablename__ = "scanned_urls"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    original_url = Column(String(2048), nullable=False)
    normalized_url = Column(String(2048), nullable=False, index=True)
    domain = Column(String(255), nullable=False, index=True)
    ip_address = Column(String(45), nullable=True)

    scan_status = Column(String(30), default="queued", nullable=False, index=True)
    overall_risk_score = Column(Float, default=0.0, nullable=False)
    security_grade = Column(String(2), default="A", nullable=False)
    total_scans = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_scanned_at = Column(DateTime(timezone=True), nullable=True)

    scans = relationship(
        "URLScan", back_populates="url", cascade="all, delete-orphan",
        order_by="URLScan.id.desc()",
    )
    vulnerabilities = relationship(
        "ScanVulnerability", back_populates="url", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_scanned_urls_user_normalized", "user_id", "normalized_url"),
    )

    def __repr__(self) -> str:
        return f"<ScannedURL id={self.id} url={self.normalized_url} grade={self.security_grade}>"


class URLScan(Base):
    """A single scan execution against a URL. Historical rows are never mutated."""

    __tablename__ = "url_scans"

    id = Column(Integer, primary_key=True, index=True)
    url_id = Column(Integer, ForeignKey("scanned_urls.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    scan_type = Column(String(20), default="passive", nullable=False)  # passive | active
    scan_status = Column(String(30), default="queued", nullable=False, index=True)

    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    execution_duration = Column(Float, default=0.0, nullable=False)

    total_findings = Column(Integer, default=0, nullable=False)
    critical_count = Column(Integer, default=0, nullable=False)
    high_count = Column(Integer, default=0, nullable=False)
    medium_count = Column(Integer, default=0, nullable=False)
    low_count = Column(Integer, default=0, nullable=False)
    informational_count = Column(Integer, default=0, nullable=False)

    overall_risk_score = Column(Float, default=0.0, nullable=False)
    security_grade = Column(String(2), default="A", nullable=False)

    authorized = Column(Boolean, default=False, nullable=False)
    scope_notes = Column(Text, nullable=True)

    # The tool identifiers requested for this scan (persisted so queued scans
    # can be resumed after a restart) and the raw scan options.
    requested_tools = Column(JSON, default=list, nullable=False)
    scan_options = Column(JSON, default=dict, nullable=False)

    # Lists of tool identifiers that succeeded / failed / were unavailable.
    tools_executed = Column(JSON, default=list, nullable=False)
    tools_failed = Column(JSON, default=list, nullable=False)
    tools_unavailable = Column(JSON, default=list, nullable=False)

    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)

    url = relationship("ScannedURL", back_populates="scans")
    tool_results = relationship(
        "ScanToolResult", back_populates="scan", cascade="all, delete-orphan"
    )
    vulnerabilities = relationship(
        "ScanVulnerability", back_populates="scan", cascade="all, delete-orphan"
    )
    reports = relationship(
        "GeneratedReport", back_populates="scan", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<URLScan id={self.id} url_id={self.url_id} status={self.scan_status}>"


class ScanToolResult(Base):
    """Raw + parsed output of a single scanning engine for one scan."""

    __tablename__ = "scan_tool_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("url_scans.id", ondelete="CASCADE"), nullable=False, index=True)

    tool_name = Column(String(60), nullable=False, index=True)
    tool_version = Column(String(40), nullable=True)
    execution_status = Column(String(30), default="completed", nullable=False)  # completed|failed|unavailable|timeout

    # Large raw outputs live in object storage; only the reference is persisted.
    raw_output_location = Column(String(1024), nullable=True)
    parsed_output = Column(JSON, default=dict, nullable=False)

    error_message = Column(Text, nullable=True)
    execution_time = Column(Float, default=0.0, nullable=False)

    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan = relationship("URLScan", back_populates="tool_results")

    def __repr__(self) -> str:
        return f"<ScanToolResult id={self.id} tool={self.tool_name} status={self.execution_status}>"


class ScanVulnerability(Base):
    """A normalized, de-duplicated security finding discovered by a scan."""

    __tablename__ = "scan_vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("url_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    url_id = Column(Integer, ForeignKey("scanned_urls.id", ondelete="CASCADE"), nullable=False, index=True)

    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # Critical|High|Medium|Low|Informational
    confidence = Column(String(20), default="Medium", nullable=False)
    category = Column(String(60), default="general", nullable=False, index=True)

    cve_id = Column(String(40), nullable=True, index=True)
    cwe_id = Column(String(40), nullable=True)
    cvss_score = Column(Float, nullable=True)

    affected_endpoint = Column(String(2048), nullable=True)
    evidence = Column(JSON, default=dict, nullable=False)
    remediation = Column(Text, nullable=True)
    reference_links = Column(JSON, default=list, nullable=False)

    discovered_by = Column(String(60), nullable=False, index=True)
    fingerprint = Column(String(64), nullable=False, index=True)  # dedupe key within a scan
    risk_score = Column(Float, default=0.0, nullable=False)

    discovered_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan = relationship("URLScan", back_populates="vulnerabilities")
    url = relationship("ScannedURL", back_populates="vulnerabilities")

    @property
    def references(self):
        """Spec-named alias for the reference link list."""
        return self.reference_links

    def __repr__(self) -> str:
        return f"<ScanVulnerability id={self.id} title={self.title} severity={self.severity}>"


class GeneratedReport(Base):
    """An exported report artifact (PDF / JSON / HTML) for a scan."""

    __tablename__ = "generated_reports"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("url_scans.id", ondelete="CASCADE"), nullable=False, index=True)

    report_format = Column(String(10), nullable=False)  # pdf | json | html
    report_location = Column(String(1024), nullable=False)
    file_size = Column(Integer, default=0, nullable=False)
    generated_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan = relationship("URLScan", back_populates="reports")

    def __repr__(self) -> str:
        return f"<GeneratedReport id={self.id} scan_id={self.scan_id} format={self.report_format}>"

"""
Threat feed source model — persisted sync state for each external intel source.

This powers the feed's health/visibility surface and its data-integrity check:
``last_payload_sha256`` is the SHA-256 of the exact bytes fetched upstream, so any
change in the upstream payload (or silent tampering) is detectable across syncs.
"""

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Float, Text

from ..database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ThreatFeedSource(Base):
    __tablename__ = "threat_feed_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), nullable=False, unique=True, index=True)
    kind = Column(String(30), nullable=False)  # indicator kind: cve, ip, url
    url = Column(String(500), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)

    # ── Sync state (for health / visibility) ──
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(20), default="pending", nullable=False)  # ok, error, unchanged
    last_latency_ms = Column(Float, default=0.0, nullable=False)
    last_fetched_count = Column(Integer, default=0, nullable=False)
    last_accepted_count = Column(Integer, default=0, nullable=False)
    last_rejected_count = Column(Integer, default=0, nullable=False)
    last_error = Column(Text, nullable=True)

    # ── Integrity: SHA-256 of the fetched payload + totals ──
    last_payload_sha256 = Column(String(64), nullable=True)
    total_syncs = Column(Integer, default=0, nullable=False)
    total_accepted = Column(Integer, default=0, nullable=False)
    consecutive_errors = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<ThreatFeedSource name={self.name} status={self.last_status}>"

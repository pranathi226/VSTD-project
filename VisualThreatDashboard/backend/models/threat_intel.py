"""
Threat Indicator model for threat intelligence enrichment.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, DateTime, Float, JSON
)

from ..database import Base


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_value = Column(String(255), nullable=False, index=True, unique=True)  # IP, domain, URL, hash
    indicator_type = Column(String(20), nullable=False, index=True)  # ip, domain, url, hash
    provider = Column(String(50), nullable=False)  # virustotal, shodan, local
    verdict = Column(String(30), nullable=False, index=True)  # malicious, suspicious, harmless, unknown
    confidence = Column(Float, default=0.0, nullable=False)
    raw_evidence = Column(JSON, default={}, nullable=False)

    first_seen = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_updated = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<ThreatIndicator value={self.indicator_value} verdict={self.verdict}>"

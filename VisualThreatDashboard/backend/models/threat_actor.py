"""
ThreatActor model — persistent memory of previously observed attackers.

Every time a scan produces evidence against a target identifier (IP or
domain), the AdaptiveThreatLearner upserts a ThreatActor row. This gives the
platform a memory of "who has attacked before", so repeated offenders can be
recognised, escalated, and surfaced on the display.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, Float, DateTime, Boolean, JSON
)

from ..database import Base


class ThreatActor(Base):
    __tablename__ = "threat_actors"

    id = Column(Integer, primary_key=True, index=True)

    # Identity of the actor (attacker/target identifier)
    identifier = Column(String(255), unique=True, nullable=False, index=True)
    identifier_type = Column(String(20), default="ip", nullable=False)  # ip | domain

    # Learning counters
    attack_count = Column(Integer, default=0, nullable=False, index=True)
    observation_count = Column(Integer, default=0, nullable=False)

    # Learned behaviour
    distinct_techniques = Column(JSON, default=[], nullable=False)  # MITRE technique ids
    distinct_categories = Column(JSON, default=[], nullable=False)
    tools_used = Column(JSON, default=[], nullable=False)
    last_finding_title = Column(String(255), nullable=True)

    # Risk aggregation
    max_risk_score = Column(Float, default=0.0, nullable=False)
    avg_risk_score = Column(Float, default=0.0, nullable=False)
    severity_peak = Column(String(20), default="Low", nullable=False)

    # Verdict learned from history
    threat_level = Column(String(20), default="Low", nullable=False, index=True)
    is_known_attacker = Column(Boolean, default=False, nullable=False, index=True)

    notes = Column(Text, nullable=True)

    first_seen = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_seen = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    def __repr__(self) -> str:
        return (
            f"<ThreatActor id={self.id} identifier={self.identifier} "
            f"attacks={self.attack_count} level={self.threat_level}>"
        )

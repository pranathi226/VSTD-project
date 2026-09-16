"""
Incident management models for SOC operations.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, DateTime, ForeignKey, JSON
)
from sqlalchemy.orm import relationship

from ..database import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # Low, Medium, High, Critical
    status = Column(String(20), default="open", nullable=False, index=True)  # open, investigating, contained, resolved, closed
    assigned_to = Column(String(100), nullable=True)

    affected_assets = Column(JSON, default=[], nullable=False)
    techniques = Column(JSON, default=[], nullable=False)
    evidence = Column(JSON, default={}, nullable=False)
    analyst_notes = Column(Text, nullable=True)
    recommended_actions = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    closed_at = Column(DateTime(timezone=True), nullable=True)

    events = relationship(
        "IncidentEvent", back_populates="incident", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Incident id={self.id} title={self.title} status={self.status}>"


class IncidentEvent(Base):
    __tablename__ = "incident_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    security_event_id = Column(Integer, ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False)

    added_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    incident = relationship("Incident", back_populates="events")
    security_event = relationship("SecurityEvent")

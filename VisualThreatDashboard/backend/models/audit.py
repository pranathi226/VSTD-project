"""
AuditLog and DetectionRule models for security logging and rule management.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, DateTime, Boolean, JSON, ForeignKey
)

from ..database import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_email = Column(String(120), nullable=True)
    action = Column(String(100), nullable=False, index=True)  # LOGIN_SUCCESS, SCAN_STARTED, etc.
    resource = Column(String(50), nullable=True)
    resource_id = Column(String(50), nullable=True)
    source_ip = Column(String(45), nullable=True)
    user_agent = Column(String(255), nullable=True)
    success = Column(Boolean, default=True, nullable=False)
    request_id = Column(String(36), nullable=True, index=True)
    details = Column(JSON, default={}, nullable=False)

    timestamp = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    def __repr__(self) -> str:
        return f"<AuditLog action={self.action} user={self.user_email} success={self.success}>"


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(50), unique=True, nullable=False, index=True)  # NET-001, AUTH-001, etc.
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False)
    mitre_technique = Column(String(20), nullable=True)
    is_enabled = Column(Boolean, default=True, nullable=False)
    condition_config = Column(JSON, default={}, nullable=False)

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

    def __repr__(self) -> str:
        return f"<DetectionRule rule_id={self.rule_id} name={self.name} enabled={self.is_enabled}>"

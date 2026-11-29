"""
Asset and Service models for network inventory.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, DateTime, Float, ForeignKey, JSON
)
from sqlalchemy.orm import relationship

from ..database import Base


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), index=True, nullable=False, unique=True)
    hostname = Column(String(255), index=True, nullable=True)
    mac_address = Column(String(17), nullable=True)
    vendor = Column(String(100), nullable=True)
    operating_system = Column(String(100), nullable=True)
    risk_score = Column(Float, default=0.0, nullable=False)
    criticality = Column(String(20), default="medium", nullable=False)  # low, medium, high, critical

    first_seen = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_seen = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    extra_metadata = Column(JSON, default={}, nullable=False)

    # Relationships
    services = relationship(
        "Service", back_populates="asset", cascade="all, delete-orphan"
    )
    findings = relationship(
        "Finding", back_populates="asset", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Asset id={self.id} ip={self.ip_address} hostname={self.hostname}>"


class Service(Base):
    __tablename__ = "services"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    port = Column(Integer, nullable=False, index=True)
    protocol = Column(String(10), default="tcp", nullable=False)
    service_name = Column(String(100), nullable=True)
    product = Column(String(100), nullable=True)
    version = Column(String(100), nullable=True)
    banner = Column(String(500), nullable=True)
    state = Column(String(20), default="open", nullable=False)

    last_scanned = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    asset = relationship("Asset", back_populates="services")

    def __repr__(self) -> str:
        return f"<Service port={self.port}/{self.protocol} name={self.service_name}>"

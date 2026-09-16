"""
Event Correlation Engine — Correlates related security events into attack chains and incidents.
"""

from typing import List, Optional
from sqlalchemy.orm import Session

from ..models import SecurityEvent, Incident, IncidentEvent


class CorrelationEngine:
    def __init__(self, db: Session):
        self.db = db

    def correlate_events_for_ip(self, ip_address: str) -> Optional[Incident]:
        """Check events related to ip_address and group into an Incident if threshold is reached."""
        events = (
            self.db.query(SecurityEvent)
            .filter(
                (SecurityEvent.source_ip == ip_address) | (SecurityEvent.destination_ip == ip_address)
            )
            .order_by(SecurityEvent.timestamp.desc())
            .limit(20)
            .all()
        )

        if len(events) >= 3:
            # Check if incident already open for asset
            existing = (
                self.db.query(Incident)
                .filter(Incident.status.in_(["open", "investigating"]))
                .all()
            )

            for inc in existing:
                if ip_address in (inc.affected_assets or []):
                    return inc

            # Auto-create incident
            techniques = list({e.mitre_technique_id for e in events if e.mitre_technique_id})
            inc = Incident(
                title=f"Automated Intrusion Chain / Reconnaissance on {ip_address}",
                description=f"Correlated {len(events)} security events associated with asset '{ip_address}'.",
                severity="High" if len(events) >= 5 else "Medium",
                affected_assets=[ip_address],
                techniques=techniques,
                status="open",
            )
            self.db.add(inc)
            self.db.commit()
            self.db.refresh(inc)

            for ev in events:
                inc_evt = IncidentEvent(incident_id=inc.id, security_event_id=ev.id)
                self.db.add(inc_evt)

            self.db.commit()
            return inc

        return None

"""
ThreatActor schemas — API representation of learned attacker memory.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class ThreatActorOut(BaseModel):
    id: int
    identifier: str
    identifier_type: str
    attack_count: int
    observation_count: int
    distinct_techniques: List[str] = []
    distinct_categories: List[str] = []
    tools_used: List[str] = []
    last_finding_title: Optional[str] = None
    max_risk_score: float
    avg_risk_score: float
    severity_peak: str
    threat_level: str
    is_known_attacker: bool
    notes: Optional[str] = None
    first_seen: datetime
    last_seen: datetime

    model_config = ConfigDict(from_attributes=True)

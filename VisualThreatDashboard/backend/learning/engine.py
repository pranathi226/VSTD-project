"""
AdaptiveThreatLearner — learns attacker behaviour from previous attacks.

The learner maintains a persistent ThreatActor memory. Each observation
(a scan on a target that produced threat evidence) is folded into the actor's
profile. From that history it derives a threat level and a risk-escalation
bonus so that *repeat* offenders are scored higher and clearly reported on the
display.

Design goals:
- Deterministic and side-effect free apart from the supplied DB session.
- No external ML dependencies — an explainable, rule-based learning model.
- Safe to call from the scan worker; the caller owns the transaction.
"""

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy.orm import Session

from ..models.threat_actor import ThreatActor


# Escalation policy for repeat offenders (attack_count -> additive risk bonus)
_ESCALATION_TABLE = (
    (10, 25.0),   # 10+ prior attacks
    (5, 15.0),    # 5+ prior attacks
    (3, 10.0),    # 3+ prior attacks
    (2, 5.0),     # recognised repeat offender
)

_SEVERITY_ORDER = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


class AdaptiveThreatLearner:
    """Rule-based online learner that profiles previously seen attackers."""

    # ── Public API ──────────────────────────────────────────────────────

    @staticmethod
    def learn(
        db: Session,
        identifier: str,
        tool: Optional[str] = None,
        findings: Optional[Iterable[Any]] = None,
        identifier_type: str = "ip",
    ) -> ThreatActor:
        """
        Fold one observation into the actor memory and return the updated row.

        `findings` may contain Finding ORM objects or plain dicts. The caller
        owns the transaction; this method only flushes.
        """
        identifier = (identifier or "").strip().lower()
        if not identifier:
            raise ValueError("identifier is required for threat-actor learning.")

        findings = list(findings or [])

        actor = (
            db.query(ThreatActor)
            .filter(ThreatActor.identifier == identifier)
            .first()
        )
        if actor is None:
            actor = ThreatActor(
                identifier=identifier,
                identifier_type=identifier_type,
                distinct_techniques=[],
                distinct_categories=[],
                tools_used=[],
                first_seen=datetime.now(timezone.utc),
            )
            db.add(actor)

        now = datetime.now(timezone.utc)
        actor.last_seen = now
        actor.observation_count = (actor.observation_count or 0) + 1

        # An "attack" is an observation that actually produced threat evidence.
        if findings:
            actor.attack_count = (actor.attack_count or 0) + 1

        techniques = set(actor.distinct_techniques or [])
        categories = set(actor.distinct_categories or [])
        tools = set(actor.tools_used or [])

        if tool:
            tools.add(tool)

        risk_scores: List[float] = []
        peak = actor.severity_peak or "Low"

        for f in findings:
            data = AdaptiveThreatLearner._as_dict(f)
            tech = data.get("mitre_technique_id")
            if tech:
                techniques.add(tech)
            cat = data.get("category")
            if cat:
                categories.add(cat)
            sev = data.get("severity") or "Low"
            if _SEVERITY_ORDER.get(sev, 1) > _SEVERITY_ORDER.get(peak, 1):
                peak = sev
            try:
                risk_scores.append(float(data.get("risk_score") or 0.0))
            except (TypeError, ValueError):
                risk_scores.append(0.0)
            if data.get("title"):
                actor.last_finding_title = str(data["title"])[:255]

        actor.distinct_techniques = sorted(techniques)
        actor.distinct_categories = sorted(categories)
        actor.tools_used = sorted(tools)
        actor.severity_peak = peak

        if risk_scores:
            obs_max = max(risk_scores)
            actor.max_risk_score = max(actor.max_risk_score or 0.0, obs_max)
            # Incremental mean over observations that carried a risk score
            prev = actor.avg_risk_score or 0.0
            n = actor.attack_count or 1
            actor.avg_risk_score = round(((prev * (n - 1)) + obs_max) / n, 1)

        actor.threat_level = AdaptiveThreatLearner._derive_threat_level(actor)
        actor.is_known_attacker = (actor.attack_count or 0) >= 2

        db.flush()
        return actor

    @staticmethod
    def get_actor(db: Session, identifier: str) -> Optional[ThreatActor]:
        identifier = (identifier or "").strip().lower()
        if not identifier:
            return None
        return (
            db.query(ThreatActor)
            .filter(ThreatActor.identifier == identifier)
            .first()
        )

    @staticmethod
    def escalation_bonus(actor: Optional[ThreatActor]) -> float:
        """Return the additive risk bonus earned by a repeat offender."""
        if actor is None:
            return 0.0
        count = actor.attack_count or 0
        for threshold, bonus in _ESCALATION_TABLE:
            if count >= threshold:
                return bonus
        return 0.0

    # ── Internals ───────────────────────────────────────────────────────

    @staticmethod
    def _as_dict(finding: Any) -> Dict[str, Any]:
        if isinstance(finding, dict):
            return finding
        return {
            "title": getattr(finding, "title", None),
            "severity": getattr(finding, "severity", "Low"),
            "category": getattr(finding, "category", None),
            "mitre_technique_id": getattr(finding, "mitre_technique_id", None),
            "risk_score": getattr(finding, "risk_score", 0.0),
        }

    @staticmethod
    def _derive_threat_level(actor: ThreatActor) -> str:
        """Explainable threat level from observed history."""
        count = actor.attack_count or 0
        peak = actor.severity_peak or "Low"
        peak_rank = _SEVERITY_ORDER.get(peak, 1)

        if peak_rank >= 4 or count >= 10:
            return "Critical"
        if peak_rank >= 3 or count >= 5:
            return "High"
        if peak_rank >= 2 or count >= 2:
            return "Medium"
        return "Low"

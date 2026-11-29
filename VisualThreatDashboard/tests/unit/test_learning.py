"""
Unit tests for the AdaptiveThreatLearner — learning from previous attackers.
"""

from backend.learning.engine import AdaptiveThreatLearner


class _FakeFinding:
    """Minimal stand-in for a Finding ORM object."""

    def __init__(self, title, severity, category, technique, risk):
        self.title = title
        self.severity = severity
        self.category = category
        self.mitre_technique_id = technique
        self.risk_score = risk


def test_learning_recognises_repeat_offender(db_session):
    # First observation — not yet a known attacker
    actor = AdaptiveThreatLearner.learn(
        db_session,
        identifier="10.0.0.5",
        tool="nmap",
        findings=[_FakeFinding("Port scan", "Medium", "Reconnaissance", "T1046", 40.0)],
    )
    assert actor.attack_count == 1
    assert actor.is_known_attacker is False
    assert AdaptiveThreatLearner.escalation_bonus(actor) == 0.0

    # Second observation — now a recognised repeat offender
    actor = AdaptiveThreatLearner.learn(
        db_session,
        identifier="10.0.0.5",
        tool="dns",
        findings=[_FakeFinding("DNS failure", "High", "DNS Security", "T1046", 55.0)],
    )
    assert actor.attack_count == 2
    assert actor.is_known_attacker is True
    assert "nmap" in actor.tools_used and "dns" in actor.tools_used
    assert actor.threat_level in ("Medium", "High")
    assert AdaptiveThreatLearner.escalation_bonus(actor) == 5.0


def test_learning_threat_level_escalates(db_session):
    actor = None
    for i in range(5):
        actor = AdaptiveThreatLearner.learn(
            db_session,
            identifier="evil.example.com",
            tool="web",
            identifier_type="domain",
            findings=[_FakeFinding("Web issue", "High", "Web Security", "T1190", 60.0 + i)],
        )
    assert actor.attack_count == 5
    assert actor.threat_level == "High"
    assert AdaptiveThreatLearner.escalation_bonus(actor) == 15.0
    assert actor.max_risk_score >= 64.0


def test_get_actor_lookup(db_session):
    AdaptiveThreatLearner.learn(db_session, identifier="8.8.8.8", tool="port", findings=[])
    assert AdaptiveThreatLearner.get_actor(db_session, "8.8.8.8") is not None
    assert AdaptiveThreatLearner.get_actor(db_session, "missing") is None

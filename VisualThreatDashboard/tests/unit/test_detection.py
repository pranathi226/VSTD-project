"""
Unit tests for MITRE mapping, detection rules, and risk scoring engine.
"""

from backend.detection import get_mitre_info
from backend.risk import RiskEngine


def test_mitre_mapping_lookup():
    """Verify MITRE technique lookup returns valid metadata."""
    t1046 = get_mitre_info("T1046")
    assert t1046 is not None
    assert t1046.name == "Network Service Scanning"
    assert t1046.tactic == "Reconnaissance"


def test_risk_engine_calculation():
    """Verify risk scoring engine factor breakdown."""
    risk = RiskEngine.calculate_finding_risk(
        severity="High",
        confidence="Confirmed",
        cvss_score=7.5,
        asset_criticality="high",
        is_internet_exposed=True,
    )

    assert risk.total_score > 0
    assert risk.risk_level in ["Critical", "High", "Medium", "Low"]
    assert "base_severity" in risk.factors
    assert "cvss_impact" in risk.factors

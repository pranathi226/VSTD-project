"""
Risk Engine — Professional 0-100 risk scoring with factor breakdown.
"""

from typing import Dict, Any, List
from pydantic import BaseModel


class RiskScoreBreakdown(BaseModel):
    total_score: float
    risk_level: str  # Informational, Low, Medium, High, Critical
    factors: Dict[str, float]
    explanation: str


class RiskEngine:
    @staticmethod
    def calculate_finding_risk(
        severity: str,
        confidence: str,
        cvss_score: float = 0.0,
        asset_criticality: str = "medium",
        is_internet_exposed: bool = True,
    ) -> RiskScoreBreakdown:
        """Calculate prioritized risk score (0-100) with explicit contributing factor weights."""
        factors: Dict[str, float] = {}

        # Base Severity Weight
        sev_weights = {"Critical": 40.0, "High": 30.0, "Medium": 20.0, "Low": 10.0, "Informational": 0.0}
        factors["base_severity"] = sev_weights.get(severity, 10.0)

        # CVSS Score Impact
        factors["cvss_impact"] = (cvss_score / 10.0) * 20.0 if cvss_score > 0 else 0.0

        # Confidence Multiplier
        conf_mult = {"Confirmed": 1.2, "High": 1.0, "Medium": 0.8, "Low": 0.5, "Informational": 0.2}
        confidence_factor = conf_mult.get(confidence, 0.8)
        factors["confidence_factor"] = confidence_factor

        # Asset Criticality Weight
        crit_weights = {"critical": 20.0, "high": 15.0, "medium": 10.0, "low": 5.0}
        factors["asset_criticality"] = crit_weights.get(asset_criticality.lower(), 10.0)

        # Exposure Weight
        factors["internet_exposure"] = 15.0 if is_internet_exposed else 5.0

        raw_total = (factors["base_severity"] + factors["cvss_impact"] + factors["asset_criticality"] + factors["internet_exposure"]) * confidence_factor
        final_score = min(max(raw_total, 0.0), 100.0)

        if final_score >= 80:
            level = "Critical"
        elif final_score >= 60:
            level = "High"
        elif final_score >= 40:
            level = "Medium"
        elif final_score >= 20:
            level = "Low"
        else:
            level = "Informational"

        explanation = (
            f"Risk score of {final_score:.1f}/100 ({level}) computed from: Base Severity ({factors['base_severity']:.1f}), "
            f"CVSS ({factors['cvss_impact']:.1f}), Asset Criticality ({factors['asset_criticality']:.1f}), "
            f"Exposure ({factors['internet_exposure']:.1f}), with Confidence multiplier ({confidence_factor})."
        )

        return RiskScoreBreakdown(
            total_score=round(final_score, 1),
            risk_level=level,
            factors=factors,
            explanation=explanation,
        )

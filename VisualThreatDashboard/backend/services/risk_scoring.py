"""
Risk scoring & security grading for URL scans.

The overall risk score is a deterministic, explainable 0-100 value derived from
the severity distribution of de-duplicated findings. The security grade letter
maps that score onto an A-F scale.
"""

from __future__ import annotations

from typing import Dict

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]

# Contribution of a single finding, by severity.
_SEVERITY_WEIGHT: Dict[str, float] = {
    "Critical": 25.0,
    "High": 12.0,
    "Medium": 5.0,
    "Low": 1.5,
    "Informational": 0.0,
}

_GRADE_BANDS = [
    (0.0, "A"),
    (15.0, "B"),
    (35.0, "C"),
    (55.0, "D"),
    (75.0, "E"),
    (100.1, "F"),
]


def compute_risk_score(severity_counts: Dict[str, int]) -> float:
    """Return the 0-100 risk score for a severity -> count mapping."""
    total = 0.0
    for severity, count in severity_counts.items():
        total += _SEVERITY_WEIGHT.get(severity, 0.0) * max(int(count or 0), 0)
    return round(min(total, 100.0), 1)


def grade_for_score(score: float) -> str:
    """Map a 0-100 risk score to a security grade letter."""
    for threshold, letter in _GRADE_BANDS:
        if score < threshold:
            return letter
    return "F"


def grade_label(letter: str) -> str:
    return {
        "A": "Excellent", "B": "Good", "C": "Fair",
        "D": "Poor", "E": "Bad", "F": "Critical",
    }.get(letter, "Unknown")

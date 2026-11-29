"""
Detection package — Threat detection engine, rule definitions, and MITRE ATT&CK mappings.
"""

from .engine import DetectionEngine
from .mitre import get_mitre_info, MITRE_DATABASE
from .rules import BUILTIN_RULES

__all__ = ["DetectionEngine", "get_mitre_info", "MITRE_DATABASE", "BUILTIN_RULES"]

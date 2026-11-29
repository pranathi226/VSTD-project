"""
Detection Rules definition catalog.
"""

from typing import Dict, Any, List
from pydantic import BaseModel


class RuleDefinition(BaseModel):
    rule_id: str
    name: str
    severity: str
    mitre_technique_id: str
    description: str
    condition_type: str  # open_ports, failed_logins, missing_headers, etc.


BUILTIN_RULES: List[RuleDefinition] = [
    RuleDefinition(
        rule_id="NET-001",
        name="Possible Port Scan Activity",
        severity="Medium",
        mitre_technique_id="T1046",
        description="Multiple open ports detected on a single host in a short time frame.",
        condition_type="open_ports_count",
    ),
    RuleDefinition(
        rule_id="AUTH-001",
        name="Repeated Authentication Failures",
        severity="High",
        mitre_technique_id="T1078",
        description="Multiple failed login attempts detected for a single user account.",
        condition_type="failed_logins",
    ),
    RuleDefinition(
        rule_id="WEB-001",
        name="Web Application Header Hardening Deficiency",
        severity="Low",
        mitre_technique_id="T1190",
        description="Public-facing web service lacks essential HTTP security headers.",
        condition_type="missing_headers",
    ),
    RuleDefinition(
        rule_id="TLS-001",
        name="Weak or Expired TLS Configuration",
        severity="High",
        mitre_technique_id="T1190",
        description="Expired or misconfigured TLS certificate served on port 443.",
        condition_type="tls_expired",
    ),
]

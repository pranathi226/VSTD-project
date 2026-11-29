"""
Detection Engine — Evaluates scan findings and events against rule definitions to produce SecurityEvents and Findings.
"""

from typing import Dict, Any, List
from sqlalchemy.orm import Session

from .rules import BUILTIN_RULES, RuleDefinition
from .mitre import get_mitre_info
from ..models.finding import Finding, SecurityEvent


class DetectionEngine:
    def __init__(self, db: Session):
        self.db = db

    def evaluate_scan_result(self, scan_result_id: int, parsed_data: Dict[str, Any], target: str) -> List[Finding]:
        """Evaluate raw/parsed scan outputs and persist evidence-backed findings into database."""
        findings_created: List[Finding] = []

        # Check Rule NET-001: Port Scan Activity
        open_ports = parsed_data.get("open_ports", [])
        if len(open_ports) >= 5:
            mitre_info = get_mitre_info("T1046")
            finding = Finding(
                title="Possible Port Scanning / Multi-Port Exposure",
                description=f"Host '{target}' has {len(open_ports)} exposed open TCP ports.",
                severity="High" if len(open_ports) >= 10 else "Medium",
                confidence="High",
                category="Reconnaissance",
                mitre_tactic=mitre_info.tactic if mitre_info else "Reconnaissance",
                mitre_technique_id="T1046",
                mitre_technique_name=mitre_info.name if mitre_info else "Network Service Scanning",
                risk_score=min(len(open_ports) * 8.0, 90.0),
                evidence={"open_ports": open_ports, "target": target},
                remediation="Audit exposed ports and restrict network access with a firewall.",
                scan_result_id=scan_result_id,
            )
            self.db.add(finding)
            findings_created.append(finding)

        # Check Rule TLS-001: TLS Expiry
        if parsed_data.get("ssl_issues"):
            mitre_info = get_mitre_info("T1190")
            finding = Finding(
                title="Expired or Misconfigured TLS Certificate",
                description=f"Target '{target}' has TLS certificate issues.",
                severity="High",
                confidence="Confirmed",
                category="TLS Security",
                mitre_tactic="Initial Access",
                mitre_technique_id="T1190",
                mitre_technique_name=mitre_info.name if mitre_info else "Exploit Public-Facing Application",
                risk_score=65.0,
                evidence=parsed_data.get("certificate", {}),
                remediation="Renew TLS certificate and enforce modern cipher suites.",
                scan_result_id=scan_result_id,
            )
            self.db.add(finding)
            findings_created.append(finding)

        # Caller owns the transaction (e.g. scan persist sets asset_id then commits)
        return findings_created

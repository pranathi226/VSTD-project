"""
MITRE ATT&CK Technique Knowledge Base and Mapping Helper.
"""

from typing import Dict, Any, Optional
from pydantic import BaseModel


class MITRETechnique(BaseModel):
    technique_id: str
    name: str
    tactic: str
    description: str
    detection_guidance: str


MITRE_DATABASE: Dict[str, MITRETechnique] = {
    "T1046": MITRETechnique(
        technique_id="T1046",
        name="Network Service Scanning",
        tactic="Reconnaissance",
        description="Adversaries may attempt to get a listing of services running on remote hosts.",
        detection_guidance="Monitor for multiple connection attempts against different ports on a target host.",
    ),
    "T1059": MITRETechnique(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic="Execution",
        description="Adversaries may abuse command and script interpreters to execute commands.",
        detection_guidance="Monitor process execution logs for suspicious command-line flags or script engines.",
    ),
    "T1078": MITRETechnique(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Defense Evasion",
        description="Adversaries may obtain and abuse credentials of existing accounts.",
        detection_guidance="Monitor for multiple failed login attempts followed by a successful login from unusual IPs.",
    ),
    "T1003": MITRETechnique(
        technique_id="T1003",
        name="OS Credential Dumping",
        tactic="Credential Access",
        description="Adversaries may attempt to dump credentials from the operating system.",
        detection_guidance="Monitor access to LSASS process or execution of credential dumper utilities.",
    ),
    "T1566": MITRETechnique(
        technique_id="T1566",
        name="Phishing",
        tactic="Initial Access",
        description="Adversaries may send phishing messages to gain access to victim systems.",
        detection_guidance="Inspect email attachments and domain SPF/DMARC alignment.",
    ),
    "T1021": MITRETechnique(
        technique_id="T1021",
        name="Remote Services",
        tactic="Lateral Movement",
        description="Adversaries may use valid credentials to log into remote services such as SSH or RDP.",
        detection_guidance="Monitor remote logon events over ports 22 and 3389.",
    ),
    "T1190": MITRETechnique(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic="Initial Access",
        description="Adversaries may attempt to exploit vulnerabilities in internet-facing web applications.",
        detection_guidance="Monitor web server logs for injection patterns and HTTP header anomalies.",
    ),
}


def get_mitre_info(technique_id: str) -> Optional[MITRETechnique]:
    """Retrieve MITRE technique metadata by ID."""
    return MITRE_DATABASE.get(technique_id)

"""
ThreatIntelScanner — Query VirusTotal API v3 for IP/domain reputation.
"""

import time
import re
import httpx
from typing import Dict, Any, Optional, List

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from ..config import settings
from ..security.target_validation import sanitize_and_validate_target


class ThreatIntelScanner(BaseScanner):
    name = "virustotal"
    description = "VirusTotal v3 Threat Intelligence API lookup"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        target = sanitize_and_validate_target(target)
        api_key = (options or {}).get("api_key") or settings.VIRUSTOTAL_API_KEY

        if not api_key:
            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="completed",
                raw_output="VirusTotal API key not configured. Set VIRUSTOTAL_API_KEY in .env.",
                parsed_result={"notice": "no_api_key"},
                duration_seconds=time.time() - start_time,
            )

        is_ip = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target))
        endpoint = f"ip_addresses/{target}" if is_ip else f"domains/{target}"

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/{endpoint}",
                    headers={"x-apikey": api_key},
                )

            if resp.status_code != 200:
                return ScannerOutput(
                    scanner_name=self.name,
                    target=target,
                    status="failed",
                    raw_output=f"VirusTotal API HTTP {resp.status_code}: {resp.text[:200]}",
                    error_message=f"http_{resp.status_code}",
                    duration_seconds=time.time() - start_time,
                )

            data = resp.json()
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            findings: List[NormalizedFinding] = []
            if malicious + suspicious > 0:
                findings.append(
                    NormalizedFinding(
                        title=f"VirusTotal Detection ({malicious} malicious engines)",
                        description=f"Target '{target}' flagged as malicious by {malicious} engine(s) and suspicious by {suspicious} engine(s).",
                        severity="High" if malicious >= 3 else "Medium",
                        confidence="High",
                        category="Threat Intelligence",
                        evidence=stats,
                        remediation="Investigate host reputation and block if unverified.",
                    )
                )

            score = min((malicious * 15.0) + (suspicious * 5.0), 100.0)
            risk_level = "High" if score >= 50 else ("Medium" if score >= 20 else "Low")

            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="completed",
                raw_output=f"VirusTotal Analysis for {target}:\nMalicious: {malicious}\nSuspicious: {suspicious}",
                parsed_result=stats,
                findings=findings,
                threat_score=score,
                risk_level=risk_level,
                duration_seconds=time.time() - start_time,
            )

        except Exception as e:
            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="error",
                raw_output=f"VirusTotal lookup error: {str(e)}",
                error_message=str(e),
                duration_seconds=time.time() - start_time,
            )

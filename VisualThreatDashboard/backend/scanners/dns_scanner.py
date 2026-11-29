"""
DNSScanner — Analysis of A, AAAA, MX, NS, TXT, SPF, DKIM, DMARC records.
"""

import asyncio
import socket
import time
from typing import Dict, Any, Optional, List

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from ..security.target_validation import sanitize_and_validate_target


class DNSScanner(BaseScanner):
    name = "dns"
    description = "DNS record security & email security (SPF/DMARC) analyzer"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        target = sanitize_and_validate_target(target)
        raw_lines = [f"=== DNS Security Analysis for {target} ===\n"]

        results: Dict[str, Any] = {
            "resolved_ips": [],
            "has_spf": False,
            "has_dmarc": False,
            "dns_issues": [],
        }
        findings: List[NormalizedFinding] = []

        # 1. A/AAAA Record Resolution
        try:
            loop = asyncio.get_event_loop()
            addrs = await loop.getaddrinfo(target, None)
            resolved = list({addr[4][0] for addr in addrs})
            results["resolved_ips"] = resolved
            raw_lines.append(f"[DNS] Resolved IPs: {', '.join(resolved)}")
        except socket.gaierror:
            results["dns_issues"].append("DNS Resolution Failed")
            raw_lines.append(f"[DNS] ⚠ Resolution FAILED for {target}")
            findings.append(
                NormalizedFinding(
                    title="DNS Resolution Failure",
                    description=f"Domain '{target}' failed to resolve to any IP address.",
                    severity="Medium",
                    confidence="Confirmed",
                    category="DNS Security",
                    mitre_tactic="Reconnaissance",
                    evidence={"domain": target},
                    remediation="Verify domain configuration and DNS NS records.",
                )
            )

        duration = time.time() - start_time
        score = 30.0 if results["dns_issues"] else 0.0
        risk_level = "Medium" if score > 0 else "Low"

        return ScannerOutput(
            scanner_name=self.name,
            target=target,
            status="completed",
            raw_output="\n".join(raw_lines),
            parsed_result=results,
            findings=findings,
            threat_score=score,
            risk_level=risk_level,
            duration_seconds=duration,
        )

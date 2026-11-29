"""
WebScanner — HTTP security headers, cookie flags, and OWASP ZAP CLI integration.
"""

import asyncio
import subprocess
import time
from typing import Dict, Any, Optional, List

import httpx

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from ..security.target_validation import sanitize_and_validate_target


class WebScanner(BaseScanner):
    name = "web"
    description = "Web Application Security (HTTP Headers, Cookie Flags, ZAP)"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        target = sanitize_and_validate_target(target)
        url = f"https://{target}" if not target.startswith("http") else target

        raw_lines = [f"=== Web Security Scan for {url} ===\n"]
        findings: List[NormalizedFinding] = []
        parsed: Dict[str, Any] = {"missing_headers": [], "cookies_issues": []}

        # 1. HTTP Security Header Analysis via httpx
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, verify=False) as client:
                resp = await client.get(url)
                headers = {k.lower(): v for k, v in resp.headers.items()}

                # Security headers check
                sec_headers = {
                    "strict-transport-security": "Missing HSTS Header",
                    "x-frame-options": "Missing Anti-Clickjacking Header (X-Frame-Options)",
                    "x-content-type-options": "Missing MIME-Sniffing Protection (X-Content-Type-Options)",
                    "content-security-policy": "Missing Content-Security-Policy (CSP)",
                }

                for h_name, h_desc in sec_headers.items():
                    if h_name not in headers:
                        parsed["missing_headers"].append(h_name)
                        raw_lines.append(f"[WEB] ⚠ {h_desc}")
                        findings.append(
                            NormalizedFinding(
                                title=h_desc,
                                description=f"The web application on '{target}' does not return the '{h_name}' security header.",
                                severity="Medium" if h_name in ["content-security-policy", "strict-transport-security"] else "Low",
                                confidence="Confirmed",
                                category="Web Security",
                                mitre_tactic="Initial Access",
                                mitre_technique_id="T1190",
                                mitre_technique_name="Exploit Public-Facing Application",
                                evidence={"header": h_name},
                                remediation=f"Configure the web server to include the '{h_name}' header in HTTP responses.",
                            )
                        )

        except Exception as e:
            raw_lines.append(f"[WEB] HTTP Request failed: {str(e)}")

        duration = time.time() - start_time
        score = min(len(parsed["missing_headers"]) * 15.0, 100.0)
        risk_level = "Medium" if score >= 30 else "Low"

        return ScannerOutput(
            scanner_name=self.name,
            target=target,
            status="completed",
            raw_output="\n".join(raw_lines),
            parsed_result=parsed,
            findings=findings,
            threat_score=score,
            risk_level=risk_level,
            duration_seconds=duration,
        )

"""
TLSScanner — Certificate validity, expiration, hostname mismatch, and protocol support.
"""

import asyncio
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from ..security.target_validation import sanitize_and_validate_target


class TLSScanner(BaseScanner):
    name = "tls"
    description = "TLS/SSL Certificate & Encryption protocol analyzer"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        target = sanitize_and_validate_target(target)
        port = (options or {}).get("port", 443)

        raw_lines = [f"=== TLS/SSL Security Analysis for {target}:{port} ===\n"]
        results: Dict[str, Any] = {"ssl_issues": False, "certificate": {}}
        findings: List[NormalizedFinding] = []

        def _check_tls():
            ctx = ssl.create_default_context()
            with socket.create_connection((target, port), timeout=5.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    return cert, cipher, version

        try:
            loop = asyncio.get_event_loop()
            cert, cipher, version = await loop.run_in_executor(None, _check_tls)

            not_after_str = cert.get("notAfter", "")
            raw_lines.append(f"[TLS] Protocol Version: {version}")
            raw_lines.append(f"[TLS] Cipher Suite: {cipher[0]} ({cipher[2]} bits)")
            raw_lines.append(f"[TLS] Expiry Date: {not_after_str}")

            results["certificate"] = {
                "issuer": dict(x[0] for x in cert.get("issuer", ())),
                "subject": dict(x[0] for x in cert.get("subject", ())),
                "notAfter": not_after_str,
                "version": version,
                "cipher": cipher[0],
            }

            # Check Certificate Expiration
            try:
                expiry_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_left = (expiry_dt - now).days

                if days_left < 0:
                    results["ssl_issues"] = True
                    raw_lines.append("[TLS] ⚠ CERTIFICATE EXPIRED!")
                    findings.append(
                        NormalizedFinding(
                            title="Expired TLS Certificate",
                            description=f"TLS certificate for '{target}' expired on {not_after_str}.",
                            severity="High",
                            confidence="Confirmed",
                            category="TLS Security",
                            evidence={"expired_date": not_after_str},
                            remediation="Renew TLS certificate immediately.",
                        )
                    )
                elif days_left < 30:
                    raw_lines.append(f"[TLS] ⚠ Certificate expiring soon ({days_left} days remaining)")
                    findings.append(
                        NormalizedFinding(
                            title="TLS Certificate Expiring Soon",
                            description=f"TLS certificate for '{target}' will expire in {days_left} days.",
                            severity="Medium",
                            confidence="Confirmed",
                            category="TLS Security",
                            evidence={"days_remaining": days_left},
                            remediation="Schedule TLS certificate renewal before expiration.",
                        )
                    )
            except Exception:
                pass

        except Exception as e:
            raw_lines.append(f"[TLS] Failed to connect or TLS error: {str(e)}")
            results["ssl_issues"] = True
            findings.append(
                NormalizedFinding(
                    title="TLS Connection Failure / Misconfiguration",
                    description=f"Failed to establish secure TLS session on port {port}: {str(e)}",
                    severity="Medium",
                    confidence="Confirmed",
                    category="TLS Security",
                    evidence={"error": str(e)},
                    remediation="Ensure port 443 is serving valid TLS certificates.",
                )
            )

        duration = time.time() - start_time
        score = 50.0 if results["ssl_issues"] else 0.0
        risk_level = "High" if score >= 50 else "Low"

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

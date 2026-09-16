"""
PortScanner — Pure-Python asynchronous TCP port & banner grabbing scanner.
"""

import asyncio
import time
from typing import Dict, Any, Optional, List

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from ..security.target_validation import sanitize_and_validate_target

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443]


class PortScanner(BaseScanner):
    name = "port"
    description = "Async TCP port probing & banner grabbing"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        target = sanitize_and_validate_target(target)
        ports_to_scan = (options or {}).get("ports", COMMON_PORTS)

        open_ports: List[Dict[str, Any]] = []
        findings: List[NormalizedFinding] = []
        raw_lines = [f"=== TCP Port Probe for {target} ===\n"]

        async def _probe_port(port: int):
            try:
                conn = asyncio.open_connection(target, port)
                reader, writer = await asyncio.wait_for(conn, timeout=1.5)
                banner = ""
                try:
                    banner_data = await asyncio.wait_for(reader.read(100), timeout=1.0)
                    banner = banner_data.decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass

                writer.close()
                await writer.wait_closed()

                open_ports.append({"port": port, "banner": banner})
                raw_lines.append(f"[PORT] {port}/tcp — OPEN {f'Banner: {banner[:50]}' if banner else ''}")

                severity = "High" if port in [21, 23, 445, 3389] else "Medium"
                findings.append(
                    NormalizedFinding(
                        title=f"Open Port {port}/TCP",
                        description=f"Port {port} responded to TCP connection attempts.",
                        severity=severity,
                        confidence="Confirmed",
                        category="Reconnaissance",
                        mitre_tactic="Reconnaissance",
                        mitre_technique_id="T1046",
                        mitre_technique_name="Network Service Scanning",
                        evidence={"port": port, "banner": banner},
                        remediation="Disable unnecessary services and enforce access control policies.",
                    )
                )
            except Exception:
                pass

        await asyncio.gather(*[_probe_port(p) for p in ports_to_scan])

        duration = time.time() - start_time
        score = min(len(open_ports) * 15.0, 100.0)
        risk_level = "High" if score >= 60 else ("Medium" if score >= 30 else "Low")

        return ScannerOutput(
            scanner_name=self.name,
            target=target,
            status="completed",
            raw_output="\n".join(raw_lines),
            parsed_result={"open_ports": open_ports},
            findings=findings,
            threat_score=score,
            risk_level=risk_level,
            duration_seconds=duration,
        )

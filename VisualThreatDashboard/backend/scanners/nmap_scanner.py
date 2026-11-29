"""
NmapScanner — Port scanning, service version detection, and OS fingerprinting via Nmap.
"""

import asyncio
import subprocess
import time
from typing import Dict, Any, Optional, List

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from ..security.target_validation import sanitize_and_validate_target


class NmapScanner(BaseScanner):
    name = "nmap"
    description = "Nmap port scanning & service version detection"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        target = sanitize_and_validate_target(target)
        opts = options or {}
        fast_mode = opts.get("fast", True)

        # Build nmap command safely as list of arguments (NO shell=True)
        cmd = ["nmap", "-sV", "--open", "-oG", "-"]
        if fast_mode:
            cmd.extend(["-F", "-T4"])
        else:
            cmd.extend(["-T3"])
        cmd.append(target)

        try:
            # Run asynchronously
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180.0)

            raw = stdout.decode("utf-8", errors="ignore") + stderr.decode("utf-8", errors="ignore")

            open_ports: List[Dict[str, Any]] = []
            findings: List[NormalizedFinding] = []

            for line in raw.splitlines():
                if "/open/" in line:
                    port_section = line.split("Ports: ")[-1] if "Ports: " in line else ""
                    for entry in port_section.split(","):
                        entry = entry.strip()
                        parts = entry.split("/")
                        if len(parts) >= 5:
                            port_num = int(parts[0]) if parts[0].isdigit() else 0
                            state = parts[1]
                            protocol = parts[2]
                            service = parts[4]

                            open_ports.append({
                                "port": port_num,
                                "state": state,
                                "protocol": protocol,
                                "service": service,
                            })

                            # Check for risky open ports
                            severity = "Low"
                            if port_num in [21, 23, 445, 3389]:
                                severity = "High"
                            elif port_num in [22, 80, 443, 8080, 8443]:
                                severity = "Medium"

                            findings.append(
                                NormalizedFinding(
                                    title=f"Exposed Port {port_num}/{protocol} ({service})",
                                    description=f"Port {port_num} is exposed and running service '{service}'.",
                                    severity=severity,
                                    confidence="Confirmed",
                                    category="Reconnaissance",
                                    mitre_tactic="Reconnaissance",
                                    mitre_technique_id="T1046",
                                    mitre_technique_name="Network Service Scanning",
                                    evidence={"port": port_num, "protocol": protocol, "service": service},
                                    remediation=f"Ensure port {port_num} is protected by firewall rules if not intended to be publicly exposed.",
                                )
                            )

            parsed = {"open_ports": open_ports, "host": target}
            duration = time.time() - start_time

            # Threat score calculation
            score = min(len(open_ports) * 10.0, 100.0)
            risk_level = "High" if score >= 60 else ("Medium" if score >= 30 else "Low")

            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="completed",
                raw_output=raw[:5000],
                parsed_result=parsed,
                findings=findings,
                threat_score=score,
                risk_level=risk_level,
                duration_seconds=duration,
            )

        except FileNotFoundError:
            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="failed",
                raw_output="Error: nmap binary not found on system path.",
                error_message="nmap_not_installed",
                duration_seconds=time.time() - start_time,
            )
        except asyncio.TimeoutError:
            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="failed",
                raw_output="Error: Nmap scan timed out after 180 seconds.",
                error_message="timeout",
                duration_seconds=180.0,
            )
        except Exception as e:
            return ScannerOutput(
                scanner_name=self.name,
                target=target,
                status="error",
                raw_output=f"Error executing Nmap: {str(e)}",
                error_message=str(e),
                duration_seconds=time.time() - start_time,
            )

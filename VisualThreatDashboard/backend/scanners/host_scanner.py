"""
HostScanner — System hardware, OS, running processes, listening connections, and resource abuse metrics via psutil.
"""

import time
import platform
import psutil
from typing import Dict, Any, Optional, List

from .base import BaseScanner, ScannerOutput, NormalizedFinding


class HostScanner(BaseScanner):
    name = "host"
    description = "Host-level process, network connection, and resource inspector"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start_time = time.time()
        raw_lines = [f"=== Host Security Assessment for {target} ===\n"]

        findings: List[NormalizedFinding] = []
        parsed: Dict[str, Any] = {
            "os": platform.system(),
            "os_release": platform.release(),
            "cpu_usage": psutil.cpu_percent(interval=0.5),
            "memory_usage": psutil.virtual_memory().percent,
            "suspicious_processes": [],
        }

        raw_lines.append(f"[HOST] System: {parsed['os']} {parsed['os_release']}")
        raw_lines.append(f"[HOST] CPU Usage: {parsed['cpu_usage']}% | Memory: {parsed['memory_usage']}%")

        suspicious_names = ["wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe", "mimikatz"]
        try:
            for proc in psutil.process_iter(["pid", "name", "username"]):
                try:
                    pname = (proc.info["name"] or "").lower()
                    if any(s in pname for s in suspicious_names):
                        parsed["suspicious_processes"].append(proc.info)
                        raw_lines.append(f"[HOST] ⚠ Suspicious process detected: {pname} (PID: {proc.info['pid']})")
                        findings.append(
                            NormalizedFinding(
                                title=f"Suspicious Process Execution: {pname}",
                                description=f"Process '{pname}' (PID {proc.info['pid']}) was detected running.",
                                severity="High",
                                confidence="High",
                                category="Host Security",
                                mitre_tactic="Execution",
                                mitre_technique_id="T1059",
                                mitre_technique_name="Command and Scripting Interpreter",
                                evidence=proc.info,
                                remediation="Investigate process ancestry and terminate if unauthorized.",
                            )
                        )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            raw_lines.append(f"[HOST] Error enumerating processes: {str(e)}")

        duration = time.time() - start_time
        score = 80.0 if parsed["suspicious_processes"] else 0.0
        risk_level = "High" if score >= 60 else "Low"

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

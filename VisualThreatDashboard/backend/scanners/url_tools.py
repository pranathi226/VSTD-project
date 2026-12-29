"""
External security-tool wrappers for the URL Security Scanner.

Each class wraps one command-line security tool, declares how to build its
command and how to parse its output into ``NormalizedFinding`` objects. Tools
that are not installed are reported as ``unavailable`` by the base class — no
results are ever fabricated.

Tools that write structured output do so into ``options["workdir"]`` (a
per-scan temporary directory supplied by the orchestrator).
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .base import NormalizedFinding
from .external import ExternalToolScanner


def _workdir(options: Dict[str, Any]) -> str:
    wd = options.get("workdir") or os.getcwd()
    os.makedirs(wd, exist_ok=True)
    return wd


def _host_of(target: str) -> str:
    """Extract the bare hostname from a URL or host:port string."""
    return target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]


def _read_json_file(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _sev(value: Any, default: str = "Medium") -> str:
    v = str(value or "").strip().lower()
    mapping = {
        "critical": "Critical", "high": "High", "medium": "Medium",
        "low": "Low", "info": "Informational", "informational": "Informational",
        "unknown": default, "": default,
    }
    return mapping.get(v, default)


# ─────────────────────────────────────────────────────────────────────────────
# A. Web vulnerability scanners
# ─────────────────────────────────────────────────────────────────────────────

class ZapScanner(ExternalToolScanner):
    name = "zap"
    description = "OWASP ZAP automated web vulnerability scan (baseline)"
    binaries = ["zap-baseline.py", "zap-full-scan.py", "zap.sh", "zaproxy"]
    version_args = ["-version"]
    requires_authorization = True
    order = 200

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        report = os.path.join(_workdir(options), "zap_report.json")
        binary = self.binary_path() or self.binaries[0]
        if binary.endswith("zap-baseline.py") or binary.endswith("zap-full-scan.py"):
            return [binary, "-t", target, "-J", report, "-m", "5", "-T", "10"]
        # Raw zap.sh: run a quick baseline scan then shutdown.
        return [binary, "-cmd", "-quickurl", target, "-quickout", report]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        report = _read_json_file(os.path.join(_workdir(options), "zap_report.json"))
        findings: List[NormalizedFinding] = []
        parsed: Dict[str, Any] = {"alerts": 0}
        if not report:
            return {"note": "no machine-readable ZAP report produced"}, findings

        sites = report.get("site") or []
        for site in sites:
            for alert in site.get("alerts", []):
                risk = alert.get("riskdesc", "")
                severity = _sev(risk.split(" ")[0] if risk else "Medium")
                instances = alert.get("instances") or [{}]
                endpoint = instances[0].get("uri") or target
                cwe = alert.get("cweid")
                findings.append(NormalizedFinding(
                    title=alert.get("alert", "ZAP finding"),
                    description=(alert.get("desc") or "").strip()[:2000],
                    severity=severity,
                    confidence=_sev(alert.get("confidence"), "Medium"),
                    category="Web Vulnerability",
                    cwe_id=f"CWE-{cwe}" if cwe else None,
                    affected_endpoint=endpoint,
                    evidence={"solution": alert.get("solution"), "instances": len(instances)},
                    remediation=alert.get("solution"),
                    references=[r for r in (alert.get("reference") or "").split("\n") if r][:5],
                ))
        parsed["alerts"] = len(findings)
        return parsed, findings


class NucleiScanner(ExternalToolScanner):
    name = "nuclei"
    description = "Nuclei template-based vulnerability detection"
    binaries = ["nuclei"]
    version_args = ["-version"]
    requires_authorization = True
    order = 190

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        cmd = [self.binary_path() or "nuclei", "-u", target, "-jsonl", "-silent", "-no-color"]
        severity = options.get("nuclei_severity")
        if severity:
            cmd += ["-severity", severity]
        templates = options.get("nuclei_templates")
        if templates:
            cmd += ["-t", templates]
        if not options.get("nuclei_allow_intrusive", False):
            cmd += ["-exclude-tags", "intrusive,dos,fuzz"]
        return cmd

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        findings: List[NormalizedFinding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            info = item.get("info") or {}
            classification = info.get("classification") or {}
            cve = classification.get("cve-id")
            if isinstance(cve, list):
                cve = cve[0] if cve else None
            cwe = classification.get("cwe-id")
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else None
            findings.append(NormalizedFinding(
                title=info.get("name") or item.get("template-id", "Nuclei finding"),
                description=(info.get("description") or "").strip()[:2000],
                severity=_sev(info.get("severity"), "Medium"),
                confidence="Confirmed",
                category="Web Vulnerability",
                cve_id=(cve.upper() if cve else None),
                cwe_id=(cwe if cwe and str(cwe).upper().startswith("CWE") else (f"CWE-{cwe}" if cwe else None)),
                affected_endpoint=item.get("matched-at") or item.get("host") or target,
                evidence={"template_id": item.get("template-id"), "matcher": item.get("matcher-name")},
                remediation=info.get("remediation"),
                references=info.get("reference") or [],
            ))
        return {"templates_matched": len(findings)}, findings


class NiktoScanner(ExternalToolScanner):
    name = "nikto"
    description = "Nikto web server misconfiguration & vulnerability scan"
    binaries = ["nikto", "nikto.pl"]
    version_args = ["-Version"]
    requires_authorization = True
    order = 210

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        return [self.binary_path() or "nikto", "-h", target, "-ask", "no", "-nointeractive", "-maxtime", "120s"]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        findings: List[NormalizedFinding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if line.startswith("+ ") and ":" in line:
                body = line[2:].strip()
                title, _, detail = body.partition(":")
                findings.append(NormalizedFinding(
                    title=f"Nikto: {title.strip()[:180]}",
                    description=body[:2000],
                    severity="Medium",
                    confidence="High",
                    category="Web Server Misconfiguration",
                    affected_endpoint=target,
                    evidence={"detail": detail.strip()},
                    remediation="Review the reported server configuration and apply the recommended hardening.",
                ))
        return {"items": len(findings)}, findings


class WapitiScanner(ExternalToolScanner):
    name = "wapiti"
    description = "Wapiti web application vulnerability assessment"
    binaries = ["wapiti", "wapiti3"]
    version_args = ["--version"]
    requires_authorization = True
    order = 205

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        report = os.path.join(_workdir(options), "wapiti_report.json")
        return [self.binary_path() or "wapiti", "-u", target, "-f", "json", "-o", report, "--flush-session"]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        report = _read_json_file(os.path.join(_workdir(options), "wapiti_report.json"))
        findings: List[NormalizedFinding] = []
        if not report:
            return {"note": "no machine-readable Wapiti report produced"}, findings
        for vtype, items in (report.get("vulnerabilities") or {}).items():
            for item in items or []:
                findings.append(NormalizedFinding(
                    title=f"Wapiti: {vtype}",
                    description=str(item.get("info") or vtype)[:2000],
                    severity=_sev(item.get("level", "Medium")),
                    confidence="High",
                    category="Web Vulnerability",
                    affected_endpoint=item.get("path") or target,
                    evidence={"parameter": item.get("parameter"), "method": item.get("method"),
                              "curl": item.get("curl_command")},
                    remediation=item.get("solution"),
                    references=[item["references"]] if isinstance(item.get("references"), str) else (item.get("references") or []),
                ))
        return {"vulnerability_types": len(report.get("vulnerabilities") or {})}, findings


# ─────────────────────────────────────────────────────────────────────────────
# B. SSL/TLS analyzers
# ─────────────────────────────────────────────────────────────────────────────

class SslyzeScanner(ExternalToolScanner):
    name = "sslyze"
    description = "SSLyze SSL/TLS configuration analysis"
    binaries = ["sslyze"]
    version_args = ["--version"]
    order = 120

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        report = os.path.join(_workdir(options), "sslyze.json")
        host = target.replace("https://", "").replace("http://", "").split("/")[0]
        return [self.binary_path() or "sslyze", f"--json_out={report}", host]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        report = _read_json_file(os.path.join(_workdir(options), "sslyze.json"))
        findings: List[NormalizedFinding] = []
        if not report:
            return {"note": "no machine-readable SSLyze report produced"}, findings
        for server in report.get("server_scan_results", []):
            scan = server.get("scan_result") or {}
            # Weak protocol support
            for proto_key in ("ssl_2_0_cipher_suites", "ssl_3_0_cipher_suites", "tls_1_0_cipher_suites", "tls_1_1_cipher_suites"):
                proto = scan.get(proto_key) or {}
                if proto.get("accepted_cipher_suites"):
                    findings.append(NormalizedFinding(
                        title=f"Legacy TLS/SSL protocol accepted: {proto_key.replace('_cipher_suites','').replace('_','.')}",
                        description=f"The server accepted deprecated protocol {proto_key}.",
                        severity="High", confidence="Confirmed", category="TLS Security",
                        affected_endpoint=server.get("server_location", {}).get("hostname") or target,
                        cwe_id="CWE-327",
                        remediation="Disable legacy SSL/TLS protocol versions and allow only TLS 1.2+.",
                    ))
            # Certificate expiry
            certinfo = ((scan.get("certificate_info") or {}).get("certificate_deployments") or [])
            for dep in certinfo:
                for path in dep.get("path_validation_results", []) or []:
                    if path.get("was_validation_successful") is False:
                        findings.append(NormalizedFinding(
                            title="TLS certificate path validation failed",
                            description=str(path.get("validation_error") or "Certificate chain could not be validated.")[:1000],
                            severity="High", confidence="Confirmed", category="TLS Security",
                            remediation="Install a complete, trusted certificate chain.",
                        ))
        return {"servers": len(report.get("server_scan_results", []))}, findings


class TestSslScanner(ExternalToolScanner):
    name = "testssl"
    description = "testssl.sh TLS/SSL security checks"
    binaries = ["testssl.sh", "testssl"]
    version_args = ["--version"]
    order = 130

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        report = os.path.join(_workdir(options), "testssl.json")
        bin_path = self.binary_path() or "testssl.sh"
        # testssl.sh is a shell script; invoke via bash on POSIX. On Windows the
        # binary lookup will normally fail and the tool is reported unavailable.
        return [bin_path, "--quiet", "--jsonfile", report, target]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        report = _read_json_file(os.path.join(_workdir(options), "testssl.json"))
        findings: List[NormalizedFinding] = []
        if not report:
            # Fall back to parsing the human-readable stdout for severity markers.
            for line in stdout.splitlines():
                if any(marker in line for marker in ("VULNERABLE", "WEAK", "expired", "expiring")):
                    findings.append(NormalizedFinding(
                        title=f"testssl: {line.strip()[:160]}",
                        description=line.strip()[:2000], severity="Medium", confidence="High",
                        category="TLS Security", affected_endpoint=target,
                        remediation="Review the TLS configuration flagged by testssl.sh.",
                    ))
            return {"note": "parsed text output"}, findings
        for item in report:
            sid = (item.get("id") or "")
            sev = _sev(item.get("severity"), "Informational")
            if sev == "Informational":
                continue
            findings.append(NormalizedFinding(
                title=f"testssl: {item.get('finding') or sid}",
                description=str(item.get("finding") or "")[:2000],
                severity=sev, confidence="High", category="TLS Security",
                affected_endpoint=item.get("ip") or target,
                cwe_id=f"CWE-{item['cwe']}" if item.get("cwe") else None,
                evidence={"id": sid, "cve": item.get("cve")},
                remediation="Follow testssl.sh guidance to remediate the TLS weakness.",
                references=[f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={item['cve']}"] if item.get("cve") else [],
            ))
        return {"checks": len(report)}, findings


# ─────────────────────────────────────────────────────────────────────────────
# C. Reconnaissance / fingerprinting
# ─────────────────────────────────────────────────────────────────────────────

class WhatWebScanner(ExternalToolScanner):
    name = "whatweb"
    description = "WhatWeb website technology fingerprinting"
    binaries = ["whatweb"]
    version_args = ["--version"]
    order = 40

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        report = os.path.join(_workdir(options), "whatweb.json")
        return [self.binary_path() or "whatweb", "--log-json", report, "-a", "1", target]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        report = _read_json_file(os.path.join(_workdir(options), "whatweb.json"))
        findings: List[NormalizedFinding] = []
        technologies: Dict[str, Any] = {}
        if not report:
            return {"note": "no machine-readable WhatWeb output"}, findings
        for entry in report:
            plugins = entry.get("plugins") or {}
            technologies.update({k: v.get("version", [None])[0] if isinstance(v, dict) else None for k, v in plugins.items()})
        if technologies:
            findings.append(NormalizedFinding(
                title="Technology fingerprint disclosed",
                description="Server technology stack was fingerprinted: " + ", ".join(technologies.keys()),
                severity="Informational", confidence="High", category="Information Disclosure",
                affected_endpoint=target, evidence={"technologies": technologies},
                remediation="Minimise version banners and server headers where practical.",
            ))
        return {"technologies": technologies}, findings


class DnsReconScanner(ExternalToolScanner):
    name = "dnsrecon"
    description = "DNSRecon DNS information & configuration assessment"
    binaries = ["dnsrecon", "dnsrecon.py"]
    version_args = ["--version"]
    order = 30

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        report = os.path.join(_workdir(options), "dnsrecon.json")
        domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        return [self.binary_path() or "dnsrecon", "-d", domain, "-j", report, "--lifetime", "5"]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        report = _read_json_file(os.path.join(_workdir(options), "dnsrecon.json"))
        findings: List[NormalizedFinding] = []
        records = report if isinstance(report, list) else []
        parsed = {"records": len(records)}
        zonetransfer = [r for r in records if str(r.get("type", "")).upper() == "ZONETRANSFER"]
        if zonetransfer:
            findings.append(NormalizedFinding(
                title="DNS zone transfer permitted",
                description="The nameserver allowed an unauthenticated AXFR zone transfer.",
                severity="High", confidence="Confirmed", category="DNS Security",
                cwe_id="CWE-200", affected_endpoint=target,
                evidence={"count": len(zonetransfer)},
                remediation="Restrict AXFR to authorised secondary nameservers.",
            ))
        return parsed, findings


class SubfinderScanner(ExternalToolScanner):
    name = "subfinder"
    description = "Subfinder passive subdomain discovery"
    binaries = ["subfinder"]
    version_args = ["-version"]
    order = 20

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        return [self.binary_path() or "subfinder", "-d", domain, "-silent"]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        subdomains = [l.strip() for l in stdout.splitlines() if l.strip() and "." in l]
        findings: List[NormalizedFinding] = []
        if subdomains:
            findings.append(NormalizedFinding(
                title=f"{len(subdomains)} subdomain(s) discovered",
                description="Passive subdomain enumeration surfaced additional in-scope hosts.",
                severity="Informational", confidence="High", category="Attack Surface",
                affected_endpoint=target, evidence={"subdomains": subdomains[:200]},
                remediation="Review exposed subdomains and decommission unused hosts.",
            ))
        return {"subdomain_count": len(subdomains), "subdomains": subdomains[:500]}, findings


class HttpxProbeScanner(ExternalToolScanner):
    name = "httpx"
    description = "HTTPx HTTP service probing & metadata collection"
    binaries = ["httpx"]
    version_args = ["-version"]
    order = 25

    def is_available(self) -> bool:
        """Only the ProjectDiscovery httpx qualifies (not the Python httpx CLI)."""
        binary = self.binary_path()
        if not binary:
            return False
        version = self.version()
        if version and "projectdiscovery" in version.lower():
            return True
        # If we cannot confirm the identity, treat as unavailable to avoid noise.
        return False

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        return [self.binary_path() or "httpx", "-u", target, "-json", "-silent",
                "-status-code", "-title", "-tech-detect", "-no-color"]

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        findings: List[NormalizedFinding] = []
        probe: Dict[str, Any] = {}
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                probe = json.loads(line)
            except ValueError:
                continue
        if probe:
            findings.append(NormalizedFinding(
                title="HTTP service probe",
                description=f"Responded with status {probe.get('status_code')} ({probe.get('title') or 'no title'}).",
                severity="Informational", confidence="Confirmed", category="HTTP Metadata",
                affected_endpoint=target,
                evidence={"status_code": probe.get("status_code"), "technologies": probe.get("tech") or []},
                remediation=None,
            ))
        return {"probe": probe}, findings


class NmapScanner(ExternalToolScanner):
    name = "nmap"
    description = "Nmap port & service discovery"
    binaries = ["nmap"]
    version_args = ["--version"]
    requires_authorization = True
    order = 180

    #: Ports whose exposure is considered especially risky.
    _HIGH_RISK_PORTS = {21, 23, 445, 3389, 5900, 1433, 3306, 5432, 6379, 27017}
    _MEDIUM_RISK_PORTS = {22, 80, 443, 8080, 8443, 8000, 8008}

    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        host = options.get("host") or _host_of(target)
        cmd = [self.binary_path() or "nmap", "-sV", "--open", "-oX", "-", host]
        if options.get("nmap_fast", True):
            cmd += ["-F", "-T4"]
        else:
            cmd += ["-T3"]
        return cmd

    def parse_output(self, stdout: str, stderr: str, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        import xml.etree.ElementTree as ET

        findings: List[NormalizedFinding] = []
        open_ports: List[Dict[str, Any]] = []
        try:
            root = ET.fromstring(stdout or "<nmaprun/>")
        except ET.ParseError:
            return {"note": "unparseable Nmap XML output"}, findings

        for host in root.findall("host"):
            for port in host.findall("./ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = int(port.get("portid", "0"))
                protocol = port.get("protocol", "tcp")
                service = port.find("service")
                svc_name = service.get("name") if service is not None else "unknown"
                product = service.get("product") if service is not None else None
                version = service.get("version") if service is not None else None
                banner = " ".join(p for p in (product, version) if p) or None
                open_ports.append({
                    "port": portid, "protocol": protocol, "service": svc_name, "banner": banner,
                })
                if portid in self._HIGH_RISK_PORTS:
                    severity = "High"
                elif portid in self._MEDIUM_RISK_PORTS:
                    severity = "Medium"
                else:
                    severity = "Low"
                findings.append(NormalizedFinding(
                    title=f"Exposed port {portid}/{protocol} ({svc_name})",
                    description=f"Port {portid}/{protocol} is open and running service '{svc_name}'"
                                + (f" ({banner})" if banner else "") + ".",
                    severity=severity, confidence="Confirmed", category="Network Exposure",
                    affected_endpoint=f"{_host_of(target)}:{portid}",
                    evidence={"port": portid, "protocol": protocol, "service": svc_name, "banner": banner},
                    remediation=f"Restrict access to port {portid} with firewall rules unless it is intentionally public.",
                ))
        return {"open_ports": open_ports, "host": options.get("host") or _host_of(target)}, findings


# Registry of the external URL-scanning tools, keyed by identifier.
EXTERNAL_URL_TOOLS = [
    SubfinderScanner,
    HttpxProbeScanner,
    DnsReconScanner,
    WhatWebScanner,
    SslyzeScanner,
    TestSslScanner,
    NmapScanner,
    NucleiScanner,
    ZapScanner,
    WapitiScanner,
    NiktoScanner,
]

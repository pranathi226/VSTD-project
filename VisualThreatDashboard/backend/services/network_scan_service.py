"""
Authorized network scanning service.

Runs a full discovery -> service-identification -> vulnerability-detection ->
AI-assessment cycle against the operator-authorized scan scope, then persists
everything:

    * devices      -> ``assets``
    * open ports   -> ``services``
    * findings     -> ``findings``  (surfaced in "Vulnerability & Finding
                                     Prioritization" like any other detection)
    * run record   -> ``network_scan_runs`` (incl. the AI summary)

Safety: the scan set is exactly the operator-defined allowlist
(``NETWORK_SCAN_TARGET_ALLOWLIST``, see ``scanners.network_discovery``). The
host's ambient/connected network is never enumerated on its own, and only
private IPv4 targets are ever probed. AI assessment degrades gracefully to a
deterministic heuristic.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..config import settings
from ..database import SessionLocal
from ..models import Asset, Service, Finding, SecurityEvent, NetworkScanRun
from ..risk.engine import RiskEngine
from ..services.gemini_analyst import GeminiRiskAnalyst, AIAssessmentResult
from ..services.risk_scoring import compute_risk_score
from ..scanners.network_discovery import (
    authorized_networks,
    discover_hosts,
    port_scan_host,
    hostname_for,
    SERVICE_BY_PORT,
)

_SEVERITY_RANK = {
    "informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

# Per-host port-scan concurrency bound.
_HOST_SEMAPHORE = asyncio.Semaphore(int(getattr(settings, "URL_SCAN_MAX_CONCURRENT", 4)) or 4)


# ── Vulnerability heuristics ──
# port -> (title, severity, category, rationale, remediation)
_RISKY_PORTS: Dict[int, Dict[str, str]] = {
    21: {"title": "FTP service exposed", "severity": "Medium", "category": "Insecure Service",
         "desc": "FTP transmits credentials and data in cleartext and is exposed on this host.",
         "fix": "Disable FTP; migrate to SFTP/FTPS and restrict access to trusted networks."},
    23: {"title": "Telnet service exposed", "severity": "Critical", "category": "Insecure Service",
         "desc": "Telnet provides an unencrypted, unauthenticated-capable remote shell.",
         "fix": "Disable Telnet immediately and replace it with SSH."},
    25: {"title": "SMTP service exposed", "severity": "Low", "category": "Network Exposure",
         "desc": "An SMTP service is reachable and may permit relay or banner enumeration.",
         "fix": "Restrict SMTP to known mail relays and disable open relay."},
    69: {"title": "TFTP service exposed", "severity": "Medium", "category": "Insecure Service",
         "desc": "TFTP has no authentication and can expose device configuration files.",
         "fix": "Disable TFTP unless strictly required; restrict by network ACL."},
    111: {"title": "RPCbind service exposed", "severity": "Medium", "category": "Network Exposure",
          "desc": "RPCbind can enumerate registered RPC services and aid lateral movement.",
          "fix": "Firewall port 111 to trusted hosts only."},
    135: {"title": "MSRPC endpoint mapper exposed", "severity": "Medium", "category": "Network Exposure",
          "desc": "The Windows RPC endpoint mapper is reachable and can be abused for enumeration.",
          "fix": "Block 135 at the network perimeter; keep Windows hosts patched."},
    139: {"title": "NetBIOS session service exposed", "severity": "High", "category": "Network Exposure",
          "desc": "NetBIOS session service allows share and host enumeration.",
          "fix": "Disable NetBIOS over TCP/IP and block 137-139 externally."},
    445: {"title": "SMB file sharing exposed", "severity": "High", "category": "Network Exposure",
          "desc": "SMB is exposed and is a common ransomware and lateral-movement vector.",
          "fix": "Block 445 at the perimeter, enforce SMB signing and patch SMBv1 out."},
    512: {"title": "rexec service exposed", "severity": "High", "category": "Insecure Service",
          "desc": "The legacy rexec service is unencrypted and trust-based.",
          "fix": "Disable r-services and use SSH instead."},
    513: {"title": "rlogin service exposed", "severity": "High", "category": "Insecure Service",
          "desc": "The legacy rlogin service is unencrypted and trust-based.",
          "fix": "Disable r-services and use SSH instead."},
    514: {"title": "rsh service exposed", "severity": "High", "category": "Insecure Service",
          "desc": "The legacy rsh service is unencrypted and trust-based.",
          "fix": "Disable r-services and use SSH instead."},
    873: {"title": "Rsync service exposed", "severity": "Medium", "category": "Network Exposure",
          "desc": "Rsync may allow anonymous module listing or data exfiltration.",
          "fix": "Restrict rsync to trusted hosts and require authentication."},
    1433: {"title": "Microsoft SQL Server exposed", "severity": "High", "category": "Exposed Database",
           "desc": "A database listener is reachable; weak credentials or misconfigs enable data access.",
           "fix": "Restrict the database to application hosts and enforce strong authentication."},
    1521: {"title": "Oracle database exposed", "severity": "High", "category": "Exposed Database",
           "desc": "An Oracle listener is reachable on the network.",
           "fix": "Firewall the listener and apply the latest Oracle CPU patches."},
    2049: {"title": "NFS export exposed", "severity": "High", "category": "Network Exposure",
           "desc": "An NFS service is reachable and may export sensitive shares.",
           "fix": "Restrict exports to trusted subnets with root_squash enabled."},
    2375: {"title": "Docker API exposed (unauthenticated)", "severity": "Critical", "category": "Misconfiguration",
           "desc": "The Docker daemon API is reachable and is effectively unauthenticated remote root.",
           "fix": "Never expose the Docker socket; bind to a local socket or protect with TLS+auth."},
    3306: {"title": "MySQL database exposed", "severity": "High", "category": "Exposed Database",
           "desc": "A MySQL listener is reachable on the network.",
           "fix": "Bind MySQL to application hosts only and enforce strong authentication."},
    3389: {"title": "Remote Desktop (RDP) exposed", "severity": "High", "category": "Network Exposure",
           "desc": "RDP is reachable and is a frequent brute-force and BlueKeep-style target.",
           "fix": "Place RDP behind a VPN, enable NLA and enforce MFA."},
    5432: {"title": "PostgreSQL database exposed", "severity": "High", "category": "Exposed Database",
           "desc": "A PostgreSQL listener is reachable on the network.",
           "fix": "Restrict pg_hba.conf to app hosts and enforce strong authentication."},
    5900: {"title": "VNC service exposed", "severity": "High", "category": "Insecure Service",
           "desc": "VNC is reachable and often weakly authenticated or unencrypted.",
           "fix": "Tunnel VNC over SSH/VPN and enforce strong passwords."},
    5984: {"title": "CouchDB exposed", "severity": "High", "category": "Exposed Database",
           "desc": "A CouchDB service is reachable and may allow unauthenticated access.",
           "fix": "Require authentication and restrict access to trusted hosts."},
    6379: {"title": "Redis exposed", "severity": "Critical", "category": "Exposed Database",
           "desc": "Redis is reachable and is unauthenticated by default, enabling RCE via write primitives.",
           "fix": "Bind Redis to localhost, require a password and disable dangerous commands."},
    9200: {"title": "Elasticsearch exposed", "severity": "High", "category": "Exposed Database",
           "desc": "An Elasticsearch HTTP API is reachable and may allow unauthenticated index access.",
           "fix": "Enable security features and restrict access to trusted hosts."},
    11211: {"title": "Memcached exposed", "severity": "High", "category": "Exposed Database",
            "desc": "Memcached is reachable and can be abused for data theft or amplification.",
            "fix": "Bind Memcached to localhost or trusted hosts only."},
    27017: {"title": "MongoDB exposed", "severity": "Critical", "category": "Exposed Database",
            "desc": "MongoDB is reachable and is frequently deployed without authentication.",
            "fix": "Enable authentication and restrict access to trusted hosts."},
}

# Ports considered cleartext/unencrypted transports.
_CLEARTEXT_PORTS = {21, 23, 25, 80, 110, 143, 8080}

_MITRE_SERVICE_SCAN = {
    "mitre_tactic": "Discovery",
    "mitre_technique_id": "T1046",
    "mitre_technique_name": "Network Service Discovery",
}


def _finding_dict_for_service(ip: str, svc: Dict[str, Any]) -> Dict[str, Any]:
    """Map an open service to a normalized finding dict (heuristic baseline)."""
    port = int(svc["port"])
    service = svc.get("service") or SERVICE_BY_PORT.get(port, "unknown")
    banner = svc.get("banner") or ""
    base = _RISKY_PORTS.get(port)

    evidence = {
        "source": "network_discovery",
        "host": ip,
        "port": port,
        "protocol": svc.get("protocol", "tcp"),
        "service": service,
    }
    if banner:
        evidence["banner"] = banner

    if base:
        finding = {
            "title": f"{base['title']} ({port}/tcp)",
            "description": f"{base['desc']} Service detected: {service} on {ip}:{port}"
            + (f" (banner: {banner[:120]})" if banner else "."),
            "severity": base["severity"],
            "confidence": "Confirmed",
            "category": base["category"],
            "evidence": evidence,
            "remediation": base["fix"],
        }
    else:
        # Generic exposure: informational unless it is a cleartext transport.
        severity = "Low" if port in _CLEARTEXT_PORTS else "Informational"
        finding = {
            "title": f"Open TCP port {port} ({service})",
            "description": f"Host {ip} exposes {service} on TCP port {port}.",
            "severity": severity,
            "confidence": "Confirmed",
            "category": "Reconnaissance",
            "evidence": evidence,
            "remediation": "Confirm the service is required; close or firewall unnecessary ports.",
        }

    finding.update(_MITRE_SERVICE_SCAN)
    if port in _CLEARTEXT_PORTS and base is None:
        finding["category"] = "Cleartext Protocol"
    return finding


def _severity_from_score(score: float) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Informational"


def _max_severity(a: str, b: str) -> str:
    return a if _SEVERITY_RANK.get(a.lower(), 0) >= _SEVERITY_RANK.get(b.lower(), 0) else b


async def _scan_host(ip: str) -> Dict[str, Any]:
    """Scan a single host's configured ports and return its service inventory."""
    async with _HOST_SEMAPHORE:
        services = await port_scan_host(
            ip,
            ports=settings.NETWORK_SCAN_PORTS,
            timeout=settings.NETWORK_SCAN_PORT_TIMEOUT_SECONDS,
        )
    return {"ip": ip, "services": services}


def reconcile_stale_runs() -> int:
    """Mark runs left 'running' by a previous process as failed (interrupted)."""
    session = SessionLocal()
    try:
        stale = session.query(NetworkScanRun).filter(NetworkScanRun.status == "running").all()
        for r in stale:
            r.status = "failed"
            r.error_message = "Interrupted by process restart"
            r.completed_at = r.completed_at or datetime.now(timezone.utc)
        if stale:
            session.commit()
        return len(stale)
    finally:
        session.close()


async def run_cycle(trigger: str = "auto", db=None) -> NetworkScanRun:
    """Execute one autonomous discovery + assessment cycle and persist results."""
    own_session = db is None
    session = db or SessionLocal()
    start = time.time()

    run = NetworkScanRun(trigger=trigger, status="running", subnets=[], started_at=datetime.now(timezone.utc))
    session.add(run)
    session.commit()
    session.refresh(run)

    try:
        # Scope is authorization-based: only the operator's explicit allowlist is
        # ever probed. No allowlist => nothing is scannable.
        networks = authorized_networks()
        run.subnets = [str(n) for n in networks]
        session.commit()

        if not networks:
            run.status = "skipped"
            run.error_message = (
                "No authorized scan targets configured "
                "(NETWORK_SCAN_TARGET_ALLOWLIST is empty)."
            )
            run.completed_at = datetime.now(timezone.utc)
            run.duration_seconds = time.time() - start
            session.commit()
            return run

        # 1. Discovery
        hosts = await discover_hosts(
            networks,
            timeout=settings.NETWORK_SCAN_DISCOVERY_TIMEOUT_SECONDS,
            max_hosts=settings.NETWORK_SCAN_MAX_HOSTS,
        )
        run.hosts_discovered = len(hosts)
        session.commit()

        # 2. Port & service identification (bounded concurrency)
        scans = await asyncio.gather(*[_scan_host(h["ip"]) for h in hosts])
        host_services = {s["ip"]: s["services"] for s in scans}
        run.hosts_scanned = len(hosts)
        run.services_found = sum(len(v) for v in host_services.values())
        session.commit()

        # 3. Vulnerability detection (heuristic baseline)
        candidate_findings: List[Dict[str, Any]] = []
        for host in hosts:
            ip = host["ip"]
            for svc in host_services.get(ip, []):
                candidate_findings.append(_finding_dict_for_service(ip, svc))

        # 4. AI-assisted risk assessment (Gemini) — best-effort
        analyst = GeminiRiskAnalyst()
        run.ai_enabled = analyst.configured
        if analyst.configured and candidate_findings:
            ai = await analyst.assess(
                candidate_findings,
                context={"subnets": run.subnets, "hosts": len(hosts),
                         "services": run.services_found, "trigger": trigger},
            )
        else:
            ai = AIAssessmentResult(
                status="disabled" if not settings.AI_ASSESSMENT_ENABLED else "unavailable",
                error="AI assessment skipped",
            )

        run.ai_status = ai.status
        run.ai_model = ai.model
        run.ai_summary = ai.summary
        run.ai_prioritization = ai.prioritization

        # Apply AI prioritisation back onto the findings (escalate-only severity).
        priority_by_title = {
            (p.get("title") or "").strip().lower(): p for p in (ai.prioritization or [])
        }
        for f in candidate_findings:
            ai_item = priority_by_title.get(f["title"].strip().lower())
            if not ai_item:
                continue
            f["severity"] = _max_severity(f["severity"], ai_item.get("severity") or f["severity"])
            f["evidence"] = dict(f["evidence"])
            f["evidence"]["ai"] = {
                "model": ai.model,
                "priority": ai_item.get("priority"),
                "rationale": ai_item.get("rationale"),
                "severity": ai_item.get("severity"),
            }
            if ai_item.get("remediation"):
                f["remediation"] = ai_item["remediation"]

        # 5. Persist devices, services, findings
        severity_counts: Dict[str, int] = {}
        new_count = 0
        severity_by_host: Dict[str, int] = {}

        # Upsert assets for every discovered host (even with no open ports).
        asset_by_ip: Dict[str, Asset] = {}
        now = datetime.now(timezone.utc)
        for host in hosts:
            ip = host["ip"]
            asset = session.query(Asset).filter(Asset.ip_address == ip).first()
            if not asset:
                asset = Asset(ip_address=ip, hostname=host.get("hostname") or hostname_for(ip),
                              mac_address=host.get("mac"), first_seen=now, last_seen=now)
                session.add(asset)
                session.flush()
            else:
                asset.last_seen = now
                if host.get("mac") and not asset.mac_address:
                    asset.mac_address = host["mac"]
                if host.get("hostname") and not asset.hostname:
                    asset.hostname = host["hostname"]
            asset_by_ip[ip] = asset

            for svc in host_services.get(ip, []):
                existing = (
                    session.query(Service)
                    .filter(Service.asset_id == asset.id, Service.port == svc["port"],
                            Service.protocol == svc.get("protocol", "tcp"))
                    .first()
                )
                if existing:
                    existing.last_scanned = now
                    existing.state = svc.get("state", "open")
                    if svc.get("banner"):
                        existing.banner = svc["banner"][:500]
                    if svc.get("service"):
                        existing.service_name = svc["service"]
                else:
                    session.add(Service(
                        asset_id=asset.id, port=svc["port"],
                        protocol=svc.get("protocol", "tcp"),
                        service_name=svc.get("service"),
                        banner=(svc.get("banner") or "")[:500] or None,
                        state=svc.get("state", "open"), last_scanned=now,
                    ))
        session.commit()

        # Persist findings with de-duplication (same host + title -> refresh).
        for f in candidate_findings:
            ip = f["evidence"]["host"]
            asset = asset_by_ip.get(ip)
            risk_bd = RiskEngine.calculate_finding_risk(
                severity=f["severity"], confidence=f["confidence"],
                cvss_score=float(f.get("cvss_score") or 0.0),
                asset_criticality=(asset.criticality if asset else "medium"),
            )
            severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1
            severity_by_host[ip] = severity_by_host.get(ip, 0) + 1

            existing = (
                session.query(Finding)
                .filter(Finding.asset_id == (asset.id if asset else None),
                        Finding.title == f["title"], Finding.status == "open")
                .first()
            )
            evidence = dict(f["evidence"])
            evidence["network_scan_run_id"] = run.id
            if existing:
                existing.last_detected = now
                existing.risk_score = max(existing.risk_score or 0.0, risk_bd.total_score)
                merged = dict(existing.evidence or {})
                merged.update(evidence)
                existing.evidence = merged
                existing.severity = _max_severity(existing.severity, f["severity"])
            else:
                session.add(Finding(
                    title=f["title"], description=f["description"], severity=f["severity"],
                    confidence=f["confidence"], category=f["category"],
                    mitre_tactic=f.get("mitre_tactic"), mitre_technique_id=f.get("mitre_technique_id"),
                    mitre_technique_name=f.get("mitre_technique_name"),
                    risk_score=risk_bd.total_score, evidence=evidence,
                    remediation=f.get("remediation"), asset_id=(asset.id if asset else None),
                ))
                new_count += 1

        # Update asset risk scores.
        for ip, asset in asset_by_ip.items():
            if severity_by_host.get(ip):
                asset.risk_score = max(asset.risk_score or 0.0,
                                       min(100.0, severity_by_host[ip] * 12.0))

        # 6. Security event for the cycle
        if candidate_findings:
            top_ip = max(severity_by_host, key=lambda k: severity_by_host[k]) if severity_by_host else None
            top_sev = "Informational"
            if severity_counts:
                top_sev = max(severity_counts, key=lambda s: _SEVERITY_RANK.get(s.lower(), 0))
            session.add(SecurityEvent(
                event_type="AUTHORIZED_NETWORK_SCAN",
                destination_ip=top_ip,
                severity=top_sev,
                description=(
                    f"Authorized network scan discovered {run.hosts_discovered} device(s) and "
                    f"{len(candidate_findings)} service exposure(s) across {len(run.subnets)} subnet(s)."
                ),
                mitre_technique_id="T1046",
                raw_event={"network_scan_run_id": run.id, "findings": len(candidate_findings),
                           "subnets": run.subnets, "ai_status": ai.status},
            ))

        run.findings_count = len(candidate_findings)
        run.new_findings_count = new_count
        run.severity_counts = severity_counts
        run.risk_score = compute_risk_score(severity_counts)
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        run.duration_seconds = time.time() - start
        session.commit()
        session.refresh(run)
        return run

    except Exception as exc:  # record the failure, never crash the worker
        session.rollback()
        run.status = "failed"
        run.error_message = str(exc)
        run.completed_at = datetime.now(timezone.utc)
        run.duration_seconds = time.time() - start
        session.commit()
        session.refresh(run)
        return run
    finally:
        if own_session:
            session.close()

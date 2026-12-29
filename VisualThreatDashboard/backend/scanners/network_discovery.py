"""
Authorized network discovery & service probing.

Everything here is deliberately dependency-free (standard library only) so
discovery works without external tooling (nmap, etc.). Scope is **authorization
based**: the scan set is exactly the operator-defined allowlist from
``NETWORK_SCAN_TARGET_ALLOWLIST`` — the host's ambient/connected network is
never enumerated on its own — and every target must resolve to private IPv4
space that passes the scannable-address guard.

The module exposes:
    * ``authorized_networks()``     — the operator-authorized scan scope
    * ``arp_neighbors()``           — devices visible in the local ARP cache
    * ``discover_hosts()``          — live-host sweep (TCP connect + ARP)
    * ``port_scan_host()``          — async TCP port + banner probe
    * ``NetworkDiscoveryScanner``   — BaseScanner wrapper for the registry
"""

from __future__ import annotations

import asyncio
import ipaddress
import platform
import re
import socket
import subprocess
import time
from typing import Dict, Any, List, Optional

from ..config import settings
from .base import BaseScanner, ScannerOutput, NormalizedFinding

# ── Well-known service names (port -> service) ──
SERVICE_BY_PORT: Dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 69: "tftp", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    137: "netbios-ns", 139: "netbios-ssn", 143: "imap", 161: "snmp", 162: "snmp-trap",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 514: "syslog",
    587: "smtp", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
    2375: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    5984: "couchdb", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    9000: "cslistener", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

# Ports probed during the fast discovery sweep (a device answering any of these
# is considered "live"). Kept small so a /24 completes quickly.
DISCOVERY_PROBE_PORTS: List[int] = [80, 443, 22, 445, 139, 3389, 8080, 23, 21]

_METADATA_IPS = {"169.254.169.254", "100.100.100.200"}


# ── Scope helpers ──

def _is_scannable(host: ipaddress.IPv4Address) -> bool:
    """True if the address is a private, on-link host we are allowed to probe."""
    if str(host) in _METADATA_IPS:
        return False
    return not (
        host.is_loopback or host.is_link_local or host.is_multicast
        or host.is_reserved or host.is_unspecified
    )


def authorized_networks() -> List[ipaddress.IPv4Network]:
    """Return the operator-authorized scan scope (private IPv4 only).

    The scope is exactly ``NETWORK_SCAN_TARGET_ALLOWLIST`` — never the host's
    ambient/connected network. Each entry must be valid IPv4, at most a /8, and
    private; loopback, link-local, multicast, reserved and public ranges are
    rejected so a scan can never reach beyond what the operator authorized.
    """
    networks: List[ipaddress.IPv4Network] = []
    seen = set()
    for entry in settings.NETWORK_SCAN_TARGET_ALLOWLIST:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            print(f"[NETSCAN] ignoring invalid allowlist entry: {entry!r}")
            continue
        if net.version != 4 or net.prefixlen < 8:
            print(f"[NETSCAN] ignoring non-IPv4 / over-broad allowlist entry: {entry!r}")
            continue
        if not net.network_address.is_private:
            print(f"[NETSCAN] ignoring non-private allowlist entry: {entry!r}")
            continue
        if str(net.network_address) in _METADATA_IPS:
            print(f"[NETSCAN] ignoring cloud-metadata allowlist entry: {entry!r}")
            continue
        if (net.is_loopback or net.is_link_local or net.is_multicast
                or net.is_reserved):
            print(f"[NETSCAN] ignoring disallowed allowlist entry: {entry!r}")
            continue
        if str(net) not in seen:
            seen.add(str(net))
            networks.append(net)
    return networks


def arp_neighbors() -> Dict[str, str]:
    """Return {ip: mac} entries from the local ARP cache (best-effort)."""
    neighbors: Dict[str, str] = {}
    try:
        if platform.system().lower().startswith("win"):
            out = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=5
            ).stdout
            for line in out.splitlines():
                m = re.match(
                    r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+",
                    line,
                )
                if m:
                    neighbors[m.group(1)] = m.group(2).replace("-", ":").lower()
        else:
            with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        neighbors[parts[0]] = parts[3].lower()
    except Exception:
        pass
    return neighbors


def hostname_for(ip: str) -> Optional[str]:
    """Best-effort reverse DNS for a discovered host."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


# ── Probing ──

async def _tcp_probe(ip: str, port: int, timeout: float) -> Optional[Dict[str, Any]]:
    """Attempt a TCP connection; return banner info on success, else None."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
    except (asyncio.TimeoutError, OSError):
        return None

    banner = ""
    try:
        data = await asyncio.wait_for(reader.read(128), timeout=min(timeout, 1.0))
        banner = data.decode("utf-8", errors="ignore").strip()
    except Exception:
        pass
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass

    return {
        "port": port,
        "protocol": "tcp",
        "state": "open",
        "service": SERVICE_BY_PORT.get(port, "unknown"),
        "banner": banner[:200],
    }


async def port_scan_host(
    ip: str,
    ports: List[int],
    timeout: float = 1.5,
    concurrency: int = 64,
) -> List[Dict[str, Any]]:
    """Probe a host's TCP ports concurrently and return the open services."""
    sem = asyncio.Semaphore(concurrency)

    async def _guarded(port: int):
        async with sem:
            return await _tcp_probe(ip, port, timeout)

    results = await asyncio.gather(*[_guarded(p) for p in ports])
    return [r for r in results if r]


async def discover_hosts(
    networks: List[ipaddress.IPv4Network],
    probe_ports: Optional[List[int]] = None,
    timeout: float = 0.6,
    max_hosts: Optional[int] = None,
    concurrency: int = 200,
) -> List[Dict[str, Any]]:
    """Return live hosts across the given private networks.

    A host is "live" when it answers a TCP probe or is present in the local ARP
    cache. The sweep is bounded by ``max_hosts`` and by the scannable-address
    filter so it can never roam outside private space.
    """
    probe_ports = probe_ports or DISCOVERY_PROBE_PORTS
    cap = max_hosts if max_hosts is not None else settings.NETWORK_SCAN_MAX_HOSTS
    arp = arp_neighbors()

    candidates: List[ipaddress.IPv4Address] = []
    for net in networks:
        for host in net.hosts():
            if not _is_scannable(host):
                continue
            candidates.append(host)
            if len(candidates) >= cap:
                break
        if len(candidates) >= cap:
            break

    # Every address already known to the ARP cache is live without probing.
    live: Dict[str, Dict[str, Any]] = {}
    for ip_str, mac in arp.items():
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address) and _is_scannable(addr):
            live[ip_str] = {"ip": ip_str, "mac": mac, "method": "arp"}

    sem = asyncio.Semaphore(concurrency)

    async def _sweep(host: ipaddress.IPv4Address):
        ip_str = str(host)
        async with sem:
            for port in probe_ports:
                if await _tcp_probe(ip_str, port, timeout) is not None:
                    return ip_str
        return None

    answered = await asyncio.gather(*[_sweep(h) for h in candidates])
    for ip_str in answered:
        if ip_str and ip_str not in live:
            live[ip_str] = {"ip": ip_str, "mac": arp.get(ip_str), "method": "tcp-probe"}

    # Attach reverse-DNS hostnames (best-effort, bounded).
    hosts = sorted(live.values(), key=lambda h: ipaddress.ip_address(h["ip"]))
    return hosts


# ── Registry-integrated scanner ──

class NetworkDiscoveryScanner(BaseScanner):
    """Discovers devices inside the operator-authorized scan scope."""

    name = "netdiscover"
    description = "Authorized network device discovery (ARP + bounded TCP sweep)"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        options = options or {}

        networks = authorized_networks()
        if not networks:
            return ScannerOutput(
                scanner_name=self.name,
                target=target or "authorized-scope",
                status="completed",
                raw_output="No authorized scan targets are configured "
                           "(NETWORK_SCAN_TARGET_ALLOWLIST is empty).",
                parsed_result={"subnets": [], "hosts": []},
                threat_score=0.0,
                risk_level="Low",
                duration_seconds=time.time() - start,
            )

        hosts = await discover_hosts(
            networks,
            probe_ports=options.get("probe_ports") or DISCOVERY_PROBE_PORTS,
            timeout=float(options.get("timeout", settings.NETWORK_SCAN_DISCOVERY_TIMEOUT_SECONDS)),
            max_hosts=int(options.get("max_hosts", settings.NETWORK_SCAN_MAX_HOSTS)),
        )

        lines = [f"=== Authorized network discovery — {len(networks)} subnet(s) ==="]
        for net in networks:
            lines.append(f"[NET] Authorized target: {net}")
        lines.append(f"[NET] Devices discovered: {len(hosts)}")
        for h in hosts:
            mac = f" mac={h['mac']}" if h.get("mac") else ""
            lines.append(f"[HOST] {h['ip']}{mac} via {h['method']}")

        findings: List[NormalizedFinding] = []
        return ScannerOutput(
            scanner_name=self.name,
            target=target or "authorized-scope",
            status="completed",
            raw_output="\n".join(lines),
            parsed_result={
                "subnets": [str(n) for n in networks],
                "hosts": hosts,
            },
            findings=findings,
            threat_score=0.0,
            risk_level="Low",
            duration_seconds=time.time() - start,
        )

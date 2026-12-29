"""
ScannerRegistry — Centralized registry for dynamic lookup and dispatch of scanner modules.
"""

from typing import Dict, Type, Optional, List
from .base import BaseScanner
from .nmap_scanner import NmapScanner
from .dns_scanner import DNSScanner
from .tls_scanner import TLSScanner
from .port_scanner import PortScanner
from .web_scanner import WebScanner
from .host_scanner import HostScanner
from .threat_intel_scanner import ThreatIntelScanner
from .network_discovery import NetworkDiscoveryScanner


class ScannerRegistry:
    def __init__(self):
        self._scanners: Dict[str, Type[BaseScanner]] = {}
        self.register(NmapScanner)
        self.register(DNSScanner)
        self.register(TLSScanner)
        self.register(PortScanner)
        self.register(WebScanner)
        self.register(HostScanner)
        self.register(ThreatIntelScanner)
        self.register(NetworkDiscoveryScanner)
        # Aliases
        self._scanners["custom"] = PortScanner
        self._scanners["zap"] = WebScanner

    def register(self, scanner_cls: Type[BaseScanner]):
        self._scanners[scanner_cls.name.lower()] = scanner_cls

    def get(self, name: str) -> Optional[BaseScanner]:
        cls = self._scanners.get(name.lower())
        return cls() if cls else None

    def list_available(self) -> List[str]:
        return list(self._scanners.keys())


scanner_registry = ScannerRegistry()

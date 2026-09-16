"""
Unit tests for scanner modules and registry.
"""

import pytest
from backend.scanners import scanner_registry, BaseScanner


def test_scanner_registry_lookup():
    """Verify registered scanners can be retrieved from registry."""
    scanner = scanner_registry.get("nmap")
    assert scanner is not None
    assert scanner.name == "nmap"

    scanner_dns = scanner_registry.get("dns")
    assert scanner_dns is not None
    assert scanner_dns.name == "dns"


@pytest.mark.asyncio
async def test_port_scanner_probe():
    """Test pure-Python PortScanner execution against localhost port 80."""
    scanner = scanner_registry.get("port")
    res = await scanner.scan("127.0.0.1", options={"ports": [80, 443]})
    assert res.scanner_name == "port"
    assert res.status == "completed"
    assert isinstance(res.threat_score, float)

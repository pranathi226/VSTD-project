"""
Unit & integration tests for the authorized network-scanning subsystem.

Covers the authorization scope guardrails, the heuristic vulnerability mapping,
the Gemini analyst's reliability contract, stale-run reconciliation and the API
surface.
"""

import ipaddress

import pytest

from backend.config import settings
from backend.models import Asset, Finding, NetworkScanRun, Service
from backend.scanners.network_discovery import _is_scannable, authorized_networks
from backend.services import network_scan_service as nss
from backend.services.gemini_analyst import GeminiRiskAnalyst, _extract_json
from backend.services.network_scan_service import _finding_dict_for_service


# ── Scope safety: only private, on-link hosts may ever be probed ──

def test_is_scannable_accepts_private_rejects_everything_else():
    assert _is_scannable(ipaddress.ip_address("192.168.1.10")) is True
    assert _is_scannable(ipaddress.ip_address("10.0.0.5")) is True
    assert _is_scannable(ipaddress.ip_address("127.0.0.1")) is False       # loopback
    assert _is_scannable(ipaddress.ip_address("169.254.1.1")) is False     # link-local
    assert _is_scannable(ipaddress.ip_address("169.254.169.254")) is False # cloud metadata
    assert _is_scannable(ipaddress.ip_address("224.0.0.1")) is False       # multicast


# ── Authorization scope: the allowlist is the only thing that may be scanned ──

def test_authorized_networks_is_empty_without_allowlist():
    # No configured allowlist => nothing is scannable.
    assert authorized_networks() == []


def test_authorized_networks_accepts_private_rejects_public_and_risky(monkeypatch):
    monkeypatch.setattr(
        settings,
        "NETWORK_SCAN_TARGET_ALLOWLIST",
        ["10.0.0.0/24", "192.168.1.10", "8.8.8.8", "127.0.0.1",
         "169.254.169.254", "not-a-cidr"],
    )
    nets = [str(n) for n in authorized_networks()]
    assert "10.0.0.0/24" in nets
    assert "192.168.1.10/32" in nets
    # Public, loopback, metadata and malformed entries are all rejected.
    assert all(n.startswith(("10.", "192.168.")) for n in nets)
    assert len(nets) == 2


# ── Heuristic vulnerability mapping (deterministic baseline) ──

def test_risky_port_is_flagged_with_full_finding_fields():
    f = _finding_dict_for_service("10.0.0.9", {"port": 23, "service": "telnet", "protocol": "tcp"})
    assert f["severity"] == "Critical"
    assert f["confidence"] == "Confirmed"
    assert f["mitre_technique_id"] == "T1046"
    assert f["evidence"]["source"] == "network_discovery"
    assert f["remediation"]


def test_smb_port_is_high_risk_network_exposure():
    f = _finding_dict_for_service("10.0.0.9", {"port": 445, "service": "microsoft-ds", "protocol": "tcp"})
    assert f["severity"] == "High"
    assert f["category"] == "Network Exposure"


def test_generic_cleartext_port_is_low():
    f = _finding_dict_for_service("10.0.0.9", {"port": 80, "service": "http", "protocol": "tcp"})
    assert f["severity"] == "Low"
    assert f["category"] == "Cleartext Protocol"


def test_generic_port_is_informational():
    f = _finding_dict_for_service("10.0.0.9", {"port": 53, "service": "dns", "protocol": "tcp"})
    assert f["severity"] == "Informational"
    assert f["category"] == "Reconnaissance"


# ── Gemini analyst reliability contract ──

def test_extract_json_handles_fences_and_surrounding_noise():
    assert _extract_json('{"a": 1}') == {"a": 1}
    assert _extract_json('```json\n{"a": 2}\n```') == {"a": 2}
    assert _extract_json('preamble {"a": 3} epilogue') == {"a": 3}
    assert _extract_json('not json at all') is None
    assert _extract_json('') is None


@pytest.mark.asyncio
async def test_assess_is_unavailable_without_api_key():
    analyst = GeminiRiskAnalyst(api_key="")
    assert analyst.configured is False
    res = await analyst.assess([{"title": "x", "severity": "High"}])
    assert res.status == "unavailable"
    assert res.summary is None


@pytest.mark.asyncio
async def test_assess_respects_disabled_flag(monkeypatch):
    monkeypatch.setattr(settings, "AI_ASSESSMENT_ENABLED", False)
    res = await GeminiRiskAnalyst(api_key="dummy").assess([{"title": "x", "severity": "High"}])
    assert res.status == "disabled"


@pytest.mark.asyncio
async def test_assess_without_findings_is_disabled(monkeypatch):
    monkeypatch.setattr(settings, "AI_ASSESSMENT_ENABLED", True)
    res = await GeminiRiskAnalyst(api_key="dummy").assess([])
    assert res.status == "disabled"


# ── Stale-run reconciliation ──

def test_reconcile_stale_runs_marks_interrupted_runs_failed(monkeypatch, db_session):
    run = NetworkScanRun(trigger="auto", status="running")
    db_session.add(run)
    db_session.commit()

    # reconcile_stale_runs opens its own session; redirect it to the shared one
    # and neutralise close() so the fixture session survives.
    monkeypatch.setattr(nss, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(db_session, "close", lambda: None)

    assert nss.reconcile_stale_runs() == 1
    db_session.refresh(run)
    assert run.status == "failed"
    assert run.error_message


# ── End-to-end persistence (fully offline: discovery & probing are stubbed) ──

@pytest.mark.asyncio
async def test_run_cycle_persists_devices_services_and_findings(monkeypatch, db_session):
    # Authorized scope + stubbed discovery/probe so no real packets are sent.
    monkeypatch.setattr(nss, "authorized_networks",
                        lambda: [ipaddress.ip_network("10.0.0.0/24")])
    monkeypatch.setattr(nss, "hostname_for", lambda ip: None)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "")  # keep the cycle offline

    async def _fake_discover(networks, **kwargs):
        return [{"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff", "method": "tcp-probe"}]

    async def _fake_port_scan(ip, ports, timeout):
        return [{"port": 23, "protocol": "tcp", "state": "open",
                 "service": "telnet", "banner": "login:"}]

    monkeypatch.setattr(nss, "discover_hosts", _fake_discover)
    monkeypatch.setattr(nss, "port_scan_host", _fake_port_scan)

    run = await nss.run_cycle(trigger="manual", db=db_session)

    # Run record is retained and summarised.
    assert run.status == "completed"
    assert run.hosts_discovered == 1
    assert run.services_found == 1
    assert run.findings_count == 1
    assert run.severity_counts.get("Critical") == 1

    # Device + service inventory persisted.
    asset = db_session.query(Asset).filter(Asset.ip_address == "10.0.0.5").first()
    assert asset is not None
    assert db_session.query(Service).filter(Service.port == 23,
                                            Service.asset_id == asset.id).first() is not None

    # Finding persisted, prioritised and categorised for the Vulnerability page.
    finding = (
        db_session.query(Finding)
        .filter(Finding.title.like("Telnet%"))
        .first()
    )
    assert finding is not None
    assert finding.severity == "Critical"
    assert finding.mitre_technique_id == "T1046"
    assert (finding.evidence or {}).get("source") == "network_discovery"
    assert (finding.evidence or {}).get("network_scan_run_id") == run.id


@pytest.mark.asyncio
async def test_run_cycle_skips_when_no_authorized_scope(monkeypatch, db_session):
    monkeypatch.setattr(nss, "authorized_networks", lambda: [])

    run = await nss.run_cycle(trigger="manual", db=db_session)

    assert run.status == "skipped"
    assert run.hosts_discovered == 0
    assert run.findings_count == 0
    assert "NETWORK_SCAN_TARGET_ALLOWLIST" in (run.error_message or "")
    assert db_session.query(Finding).count() == 0


# ── API surface ──

def test_network_scan_status_requires_auth(client):
    assert client.get("/api/v1/network-scans/status").status_code == 401


def test_network_scan_status_reports_worker_and_ai_config(client, admin_headers):
    r = client.get("/api/v1/network-scans/status", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert "enabled" in body
    assert "ai_model" in body
    assert "network_scan_enabled" in body["settings"]
    # Nothing is scannable without an operator-defined allowlist, and the worker
    # never starts under the testing profile.
    assert body["enabled"] is False
    assert body["scope_configured"] is False
    assert body["authorized_targets"] == []


def test_network_scan_run_requires_authorization_acknowledgement(client, admin_headers):
    r = client.post("/api/v1/network-scans/run", headers=admin_headers, json={})
    assert r.status_code == 400


def test_network_scan_run_is_rejected_without_authorized_scope(client, admin_headers):
    # Acknowledged, but no allowlist configured => nothing may be scanned.
    r = client.post("/api/v1/network-scans/run", headers=admin_headers,
                    json={"acknowledge_authorization": True})
    assert r.status_code == 409


def test_network_scan_findings_endpoint_filters_by_source(client, admin_headers, db_session):
    db_session.add_all([
        Finding(title="SMB exposed", description="d", severity="High", confidence="Confirmed",
                category="Network Exposure", evidence={"source": "network_discovery", "host": "10.0.0.5"},
                remediation="fix"),
        Finding(title="URL header issue", description="d", severity="Low", confidence="Medium",
                category="Web", evidence={"source": "url_scan"}),
    ])
    db_session.commit()

    r = client.get("/api/v1/network-scans/findings", headers=admin_headers)
    assert r.status_code == 200
    titles = [f["title"] for f in r.json()]
    assert "SMB exposed" in titles
    assert "URL header issue" not in titles


def test_network_scan_devices_and_runs_start_empty(client, admin_headers):
    assert client.get("/api/v1/network-scans/devices", headers=admin_headers).json() == []
    assert client.get("/api/v1/network-scans/runs", headers=admin_headers).json() == []

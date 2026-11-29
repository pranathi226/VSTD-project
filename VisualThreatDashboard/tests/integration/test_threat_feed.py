"""
Integration tests for the live threat feed:
API surface (IOC store, source health, manual sync), the real-time broadcast
path, and behaviour under sustained load.
"""

import importlib
import json
import time
from types import SimpleNamespace

from backend.models import ThreatIndicator
from backend.threat_intel import ingestor
from backend.threat_intel.store import IndicatorRecord, bulk_upsert


# ── API surface ──


def test_sources_endpoint_requires_auth(client):
    assert client.get("/api/v1/threat-indicators/sources").status_code == 401
    assert client.post("/api/v1/threat-indicators/sync").status_code == 401


def test_indicators_endpoint_requires_auth(client):
    assert client.get("/api/v1/threat-indicators").status_code == 401


def test_sources_endpoint_lists_configured_feeds(client, admin_headers):
    res = client.get("/api/v1/threat-indicators/sources", headers=admin_headers)
    assert res.status_code == 200
    names = {row["name"] for row in res.json()}
    assert {"cisa-kev", "feodo", "ipsum", "openphish"} <= names
    for row in res.json():
        assert row["last_status"] in {"pending", "ok", "unchanged", "error"}


def _routed_fetch(url, timeout):
    """A deterministic stand-in for every upstream feed."""
    if "known_exploited_vulnerabilities" in url:
        return json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-1111",
                        "knownRansomwareCampaignUse": "Known",
                        "dateAdded": "2024-01-01",
                        "vendorProject": "Vendor",
                        "product": "Product",
                        "vulnerabilityName": "Test vuln",
                    }
                ]
            }
        ).encode()
    if "feodotracker" in url:
        return json.dumps(
            [{"ip_address": "45.9.9.9", "malware": "TestBot", "country": "US"}]
        ).encode()
    if "ipsum" in url:
        return b"45.9.9.10\t7\n45.9.9.11\t1\n"  # the second is a single-source FP
    if "openphish" in url:
        return b"http://phish.example.com/a\n"
    raise RuntimeError("unexpected url")


def test_manual_sync_endpoint_ingests_and_returns_summary(client, admin_headers, monkeypatch):
    monkeypatch.setattr(ingestor, "_fetch", _routed_fetch)

    res = client.post("/api/v1/threat-indicators/sync", headers=admin_headers)
    assert res.status_code == 200
    body = res.json()

    by_source = {r["source"]: r for r in body["results"]}
    assert by_source["cisa-kev"]["status"] == "ok"
    assert by_source["feodo"]["status"] == "ok"
    assert by_source["ipsum"]["status"] == "ok"
    # ipsum single-source entry must have been filtered out
    assert by_source["ipsum"]["rejected"] == 1
    assert body["new_indicators"] >= 3

    # Data actually landed in the store, with full context.
    listed = client.get("/api/v1/threat-indicators?limit=100", headers=admin_headers).json()
    values = {row["indicator_value"] for row in listed}
    assert {"CVE-2024-1111", "45.9.9.9", "45.9.9.10", "http://phish.example.com/a"} <= values
    assert "45.9.9.11" not in values  # false positive filtered

    cve = next(r for r in listed if r["indicator_value"] == "CVE-2024-1111")
    assert cve["raw_evidence"]["severity"] == "critical"
    assert cve["raw_evidence"]["sources"] == ["cisa-kev"]


def test_provider_filter(client, admin_headers, monkeypatch):
    monkeypatch.setattr(ingestor, "_fetch", _routed_fetch)
    client.post("/api/v1/threat-indicators/sync", headers=admin_headers)

    res = client.get("/api/v1/threat-indicators?provider=feodo", headers=admin_headers)
    assert res.status_code == 200
    rows = res.json()
    assert rows and all(r["provider"] == "feodo" for r in rows)


def test_sync_rejects_unknown_source(client, admin_headers):
    res = client.post("/api/v1/threat-indicators/sync?source=does-not-exist", headers=admin_headers)
    assert res.status_code == 400


# ── Real-time broadcast ──


def test_realtime_cycle_broadcasts_new_indicators(flask_client, db_session, monkeypatch):
    """A completed cycle must push newly ingested indicators over the socket."""
    app_module = importlib.import_module("app")
    socket_client = app_module.socketio.test_client(
        app_module.app, flask_test_client=flask_client
    )
    assert socket_client.is_connected()

    fake_indicator = {
        "id": 1,
        "indicator_value": "45.9.9.9",
        "indicator_type": "ip",
        "verdict": "malicious",
        "severity": "high",
        "confidence": 0.9,
        "provider": "feodo",
        "sources": ["feodo"],
        "context": {"malware": "TestBot"},
    }
    fake_result = SimpleNamespace(
        to_dict=lambda: {
            "source": "feodo", "status": "ok", "fetched": 1,
            "accepted": 1, "rejected": 0, "created": 1, "merged": 0,
            "latency_ms": 12.0, "error": None,
        }
    )
    monkeypatch.setattr(
        app_module,
        "ingest_all",
        lambda db: {"results": [fake_result], "new_indicators": [fake_indicator]},
    )

    summary = app_module.run_threat_intel_cycle(db_session)
    assert summary["count"] == 1

    received = socket_client.get_received()
    names = [e["name"] for e in received]
    assert "threat_intel_feed" in names

    payload = next(e["args"][0] for e in received if e["name"] == "threat_intel_feed")
    assert payload["count"] == 1
    assert payload["indicators"][0]["indicator_value"] == "45.9.9.9"
    assert payload["sources"][0]["source"] == "feodo"

    socket_client.disconnect()


def test_realtime_cycle_emits_heartbeat_when_nothing_new(flask_client, db_session, monkeypatch):
    app_module = importlib.import_module("app")
    socket_client = app_module.socketio.test_client(
        app_module.app, flask_test_client=flask_client
    )

    monkeypatch.setattr(
        app_module,
        "ingest_all",
        lambda db: {"results": [], "new_indicators": []},
    )
    app_module.run_threat_intel_cycle(db_session)

    names = [e["name"] for e in socket_client.get_received()]
    assert "threat_intel_status" in names
    socket_client.disconnect()


# ── Sustained load ──


def test_store_sustains_repeated_bulk_ingestion(db_session):
    """Five cycles of 1,000 indicators each must all persist correctly."""
    total = 0
    started = time.perf_counter()
    for cycle in range(5):
        records = [
            IndicatorRecord(
                indicator_value=f"45.{cycle}.{(i // 256) % 256}.{i % 256}",
                indicator_type="ip",
                provider="loadtest",
                verdict="malicious",
                confidence=0.8,
                source="loadtest",
            )
            for i in range(1000)
        ]
        created, merged = bulk_upsert(db_session, records)
        total += len(created) + merged
        db_session.commit()
    elapsed = time.perf_counter() - started

    assert total == 5000
    assert db_session.query(ThreatIndicator).count() == 5000
    # Generous ceiling; real runs are far faster. Guards against N+1 regressions.
    assert elapsed < 30.0


def test_repeated_ingest_cycles_stay_operational(db_session, monkeypatch):
    """The ingestor must keep working across many successive cycles."""
    state = {"n": 0}

    def _fetch(url, timeout):
        state["n"] += 1
        return json.dumps(
            [{"ip_address": f"45.9.{state['n'] // 256}.{state['n'] % 256}", "malware": "Bot"}]
        ).encode()

    monkeypatch.setattr(ingestor, "_fetch", _fetch)

    for _ in range(20):
        result = ingestor.ingest_source(db_session, ingestor.SOURCES["feodo"])
        assert result.status == "ok"
        assert result.created == 1

    assert db_session.query(ThreatIndicator).count() == 20

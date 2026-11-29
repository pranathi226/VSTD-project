"""
Unit tests for the live threat-intelligence package:
validation / false-positive filtering, source parsers, the shared IOC store and
the ingestor's fetch → validate → store → integrity pipeline.
"""

import json

import pytest

from backend.models import ThreatIndicator, ThreatFeedSource
from backend.threat_intel import ingestor
from backend.threat_intel.sources import (
    SOURCES,
    parse_cisa_kev,
    parse_feodo,
    parse_ipsum,
    parse_openphish,
)
from backend.threat_intel.store import (
    IndicatorRecord,
    bulk_upsert,
    serialize_indicator,
    upsert_indicator,
)
from backend.threat_intel.validation import (
    classify_indicator,
    filter_records,
    is_public_ip,
    validate_indicator,
)


# ── Validation & false-positive filtering ──


@pytest.mark.parametrize(
    "value,expected",
    [
        ("8.8.8.8", "ip"),
        ("2606:4700:4700::1111", "ip"),
        ("example.com", "domain"),
        ("http://evil.example.com/login", "url"),
        ("a" * 64, "hash"),
        ("CVE-2024-3094", "cve"),
        ("not an indicator", None),
        ("", None),
    ],
)
def test_classify_indicator(value, expected):
    assert classify_indicator(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("8.8.8.8", True),
        ("10.0.0.1", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.1.1", False),
        ("0.0.0.0", False),
    ],
)
def test_is_public_ip(value, expected):
    assert is_public_ip(value) is expected


def test_validate_indicator_rules():
    assert validate_indicator("8.8.8.8", "ip") == (True, "ok")
    assert validate_indicator("10.0.0.1", "ip")[1] == "non_public_ip"
    assert validate_indicator("example.com", "ip")[1] == "type_mismatch"
    assert validate_indicator("example.com", "domain")[0] is True
    assert validate_indicator("x" * 300, "domain")[1] == "value_too_long"
    assert validate_indicator("8.8.8.8", "ip", allowlist=["8.8.8.8"])[1] == "allowlisted"
    assert validate_indicator("", "ip")[1] == "empty_value"


def _rec(value, itype="ip", confidence=0.9, context=None):
    return IndicatorRecord(
        indicator_value=value,
        indicator_type=itype,
        provider="test",
        verdict="malicious",
        confidence=confidence,
        context=context or {},
    )


def test_filter_records_removes_false_positives():
    records = [
        _rec("8.8.8.8", confidence=0.9),                       # accepted
        _rec("8.8.8.8", confidence=0.9),                       # duplicate in payload
        _rec("10.0.0.1", confidence=0.9),                      # non-public
        _rec("1.1.1.1", confidence=0.1),                       # low confidence
        _rec("9.9.9.9", confidence=0.9, context={"blocklist_count": 1}),  # too few sources
        _rec("93.184.216.34", confidence=0.9, context={"blocklist_count": 5}),  # accepted
    ]
    accepted, rejected = filter_records(
        records, min_confidence=0.4, min_sources=2
    )
    values = {r.indicator_value for r in accepted}
    assert values == {"8.8.8.8", "93.184.216.34"}
    assert rejected["duplicate_in_payload"] == 1
    assert rejected["non_public_ip"] == 1
    assert rejected["low_confidence"] == 1
    assert rejected["insufficient_sources"] == 1


# ── Source parsers (strict) ──


def test_parse_cisa_kev():
    payload = json.dumps(
        {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-3094",
                    "knownRansomwareCampaignUse": "Known",
                    "dateAdded": "2024-03-29",
                    "cwes": ["CWE-506"],
                    "vendorProject": "XZ",
                    "product": "liblzma",
                    "vulnerabilityName": "XZ Utils Backdoor",
                    "shortDescription": "Malicious backdoor",
                    "requiredAction": "Apply mitigations",
                    "dueDate": "2024-04-19",
                }
            ]
        }
    ).encode()
    records = parse_cisa_kev(payload)
    assert len(records) == 1
    rec = records[0]
    assert rec.indicator_value == "CVE-2024-3094"
    assert rec.indicator_type == "cve"
    assert rec.verdict == "malicious"
    assert rec.confidence == 0.99  # ransomware use raises confidence
    assert rec.severity == "critical"
    assert rec.context["vendor"] == "XZ"


def test_parse_feodo():
    payload = json.dumps(
        [
            {
                "ip_address": "203.0.113.9",
                "malware": "TrickBot",
                "port": 443,
                "status": "online",
                "as_name": "Example ASN",
                "country": "US",
                "last_online": "2024-01-01 00:00:00",
            }
        ]
    ).encode()
    records = parse_feodo(payload)
    assert len(records) == 1
    assert records[0].indicator_value == "203.0.113.9"
    assert records[0].verdict == "malicious"
    assert records[0].context["malware"] == "TrickBot"


def test_parse_ipsum_scales_severity_with_source_count():
    payload = b"# comment\n1.2.3.4\t12\n5.6.7.8\t2\n9.9.9.9\t1\n"
    records = parse_ipsum(payload)
    by_ip = {r.indicator_value: r for r in records}
    assert by_ip["1.2.3.4"].severity == "critical"
    assert by_ip["1.2.3.4"].verdict == "malicious"
    assert by_ip["5.6.7.8"].severity == "medium"
    assert by_ip["5.6.7.8"].context["blocklist_count"] == 2
    assert by_ip["9.9.9.9"].verdict == "suspicious"


def test_parse_openphish():
    payload = b"http://phish.example.com/a\n\n# comment\nhttps://phish.example.com/b\n"
    records = parse_openphish(payload)
    assert len(records) == 2
    assert all(r.indicator_type == "url" and r.verdict == "malicious" for r in records)


def test_parsers_reject_malformed_payloads():
    with pytest.raises(ValueError):
        parse_cisa_kev(b"<html>error page</html>")
    with pytest.raises(ValueError):
        parse_feodo(b'{"not": "a list"}')


def test_sources_registry_is_complete():
    for name in ("cisa-kev", "feodo", "ipsum", "openphish"):
        assert name in SOURCES
        assert SOURCES[name].url.startswith("https://")


# ── Shared IOC store ──


def test_upsert_indicator_escalates_verdict_and_merges_sources(db_session):
    first = IndicatorRecord(
        indicator_value="203.0.113.7",
        indicator_type="ip",
        provider="ipsum",
        verdict="suspicious",
        confidence=0.4,
        severity="medium",
        source="ipsum",
        tags=["aggregated-blocklist"],
    )
    ind, created = upsert_indicator(db_session, first)
    assert created is True
    assert ind.verdict == "suspicious"

    second = IndicatorRecord(
        indicator_value="203.0.113.7",
        indicator_type="ip",
        provider="feodo",
        verdict="malicious",
        confidence=0.9,
        severity="high",
        source="feodo",
        tags=["TrickBot"],
    )
    ind, created = upsert_indicator(db_session, second)
    assert created is False
    assert ind.verdict == "malicious"          # escalated
    assert ind.provider == "feodo"             # attribution follows escalation
    assert ind.confidence == 0.9
    assert set(ind.raw_evidence["sources"]) == {"ipsum", "feodo"}
    assert ind.raw_evidence["observations"] == 2
    db_session.commit()

    assert db_session.query(ThreatIndicator).count() == 1


def test_bulk_upsert_counts_created_and_merged(db_session):
    records = [
        _rec("198.51.100.1"),
        _rec("198.51.100.2"),
        _rec("198.51.100.3"),
    ]
    created, merged = bulk_upsert(db_session, records)
    assert len(created) == 3
    assert merged == 0
    db_session.commit()

    created2, merged2 = bulk_upsert(db_session, [_rec("198.51.100.1"), _rec("198.51.100.9")])
    assert len(created2) == 1
    assert merged2 == 1
    db_session.commit()

    view = serialize_indicator(created[0])
    assert view["indicator_value"] == "198.51.100.1"
    assert view["provider"] == "test"
    db_session.rollback()


# ── Ingestor pipeline (fetch mocked) ──


def _feodo_bytes(ip):
    return json.dumps([{"ip_address": ip, "malware": "TestBot", "country": "US"}]).encode()


def test_ingest_source_creates_indicators_and_records_state(db_session, monkeypatch):
    monkeypatch.setattr(ingestor, "_fetch", lambda url, timeout: _feodo_bytes("45.10.10.5"))

    spec = SOURCES["feodo"]
    result = ingestor.ingest_source(db_session, spec, timeout=5)

    assert result.status == "ok"
    assert result.fetched == 1
    assert result.accepted == 1
    assert result.created == 1
    assert result.sha256 and len(result.sha256) == 64
    assert len(result.new_indicators) == 1

    row = db_session.query(ThreatFeedSource).filter(ThreatFeedSource.name == "feodo").first()
    assert row.last_status == "ok"
    assert row.last_accepted_count == 1
    assert row.total_accepted == 1
    assert row.consecutive_errors == 0
    assert row.last_payload_sha256 == result.sha256
    db_session.rollback()


def test_ingest_source_detects_unchanged_payload(db_session, monkeypatch):
    """Identical bytes upstream must be reported as unchanged and not re-stored."""
    monkeypatch.setattr(ingestor, "_fetch", lambda url, timeout: _feodo_bytes("45.10.10.6"))
    spec = SOURCES["feodo"]

    first = ingestor.ingest_source(db_session, spec)
    assert first.status == "ok" and first.created == 1

    second = ingestor.ingest_source(db_session, spec)
    assert second.status == "unchanged"
    assert second.created == 0

    # A single indicator row exists; the second cycle stored nothing new.
    assert db_session.query(ThreatIndicator).filter(
        ThreatIndicator.indicator_value == "45.10.10.6"
    ).count() == 1
    db_session.rollback()


def test_ingest_source_records_fetch_errors_without_raising(db_session, monkeypatch):
    def _boom(url, timeout):
        raise RuntimeError("connection reset")

    monkeypatch.setattr(ingestor, "_fetch", _boom)
    result = ingestor.ingest_source(db_session, SOURCES["feodo"])

    assert result.status == "error"
    assert "connection reset" in (result.error or "")
    row = db_session.query(ThreatFeedSource).filter(ThreatFeedSource.name == "feodo").first()
    assert row.last_status == "error"
    assert row.consecutive_errors == 1
    db_session.rollback()


def test_ingest_all_isolates_failures(db_session, monkeypatch):
    """One failing source must not stop the others."""
    good = _feodo_bytes("45.10.10.7")
    openphish_body = b"http://phish.example.com/x\n"

    def _fake_fetch(url, timeout):
        if "feodotracker" in url:
            return good
        if "openphish" in url:
            return openphish_body
        raise RuntimeError("upstream down")

    monkeypatch.setattr(ingestor, "_fetch", _fake_fetch)

    outcome = ingestor.ingest_all(db_session, ["feodo", "cisa-kev", "openphish"])
    by_name = {r.source: r for r in outcome["results"]}

    assert by_name["feodo"].status == "ok"
    assert by_name["cisa-kev"].status == "error"
    assert by_name["openphish"].status == "ok"
    assert len(outcome["new_indicators"]) == 2
    db_session.rollback()

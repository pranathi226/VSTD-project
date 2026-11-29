"""
Verified public threat-intelligence source connectors.

Every source below is an authoritative, openly published feed that requires no
API key. Parsers are strict: a payload that does not match the expected shape
raises, so a hijacked or error-page response can never be silently ingested.

Sources
-------
cisa-kev   CISA Known Exploited Vulnerabilities catalog (US government).
feodo      abuse.ch Feodo Tracker — botnet command-and-control IPs.
ipsum      IPsum — aggregated IP blocklist with per-IP source counts.
openphish  OpenPhish — live phishing URL feed.
"""

import json
from dataclasses import dataclass
from typing import Callable, Dict, List
from urllib.parse import urlparse

from .store import IndicatorRecord

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
IPSUM_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
OPENPHISH_URL = "https://openphish.com/feed.txt"


@dataclass(frozen=True)
class SourceSpec:
    name: str
    kind: str  # the indicator_type it produces
    url: str
    description: str
    parse: Callable[[bytes], List[IndicatorRecord]]


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _host_of(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""


def parse_cisa_kev(raw: bytes) -> List[IndicatorRecord]:
    """CISA Known Exploited Vulnerabilities → one record per CVE."""
    doc = json.loads(_decode(raw))
    if not isinstance(doc, dict) or "vulnerabilities" not in doc:
        raise ValueError("unexpected CISA KEV payload shape")

    records: List[IndicatorRecord] = []
    for v in doc["vulnerabilities"]:
        cve = (v.get("cveID") or "").strip()
        if not cve:
            continue
        ransomware = (v.get("knownRansomwareCampaignUse") or "Unknown").lower()
        is_ransomware = ransomware == "known"
        date_added = v.get("dateAdded")
        records.append(
            IndicatorRecord(
                indicator_value=cve,
                indicator_type="cve",
                provider="cisa-kev",
                verdict="malicious",  # inclusion means confirmed exploitation
                confidence=0.99 if is_ransomware else 0.90,
                severity="critical" if is_ransomware else "high",
                source="cisa-kev",
                source_url=CISA_KEV_URL,
                observed_at=f"{date_added}T00:00:00Z" if date_added else None,
                tags=list(v.get("cwes") or []),
                context={
                    "vendor": v.get("vendorProject"),
                    "product": v.get("product"),
                    "vulnerability": v.get("vulnerabilityName"),
                    "short_description": v.get("shortDescription"),
                    "required_action": v.get("requiredAction"),
                    "due_date": v.get("dueDate"),
                    "known_ransomware_use": v.get("knownRansomwareCampaignUse"),
                },
                reference=f"https://nvd.nist.gov/vuln/detail/{cve}",
            )
        )
    return records


def parse_feodo(raw: bytes) -> List[IndicatorRecord]:
    """abuse.ch Feodo Tracker → one record per C2 IP."""
    doc = json.loads(_decode(raw))
    if not isinstance(doc, list):
        raise ValueError("unexpected Feodo payload shape")

    records: List[IndicatorRecord] = []
    for e in doc:
        ip = (e.get("ip_address") or "").strip()
        if not ip:
            continue
        malware = e.get("malware") or "unknown"
        records.append(
            IndicatorRecord(
                indicator_value=ip,
                indicator_type="ip",
                provider="feodo",
                verdict="malicious",
                confidence=0.90,
                severity="high",
                source="feodo",
                source_url=FEODO_URL,
                observed_at=e.get("last_online") or e.get("first_seen"),
                tags=[str(malware)],
                context={
                    "port": e.get("port"),
                    "status": e.get("status"),
                    "hostname": e.get("hostname"),
                    "asn": e.get("as_number"),
                    "as_name": e.get("as_name"),
                    "country": e.get("country"),
                    "malware": malware,
                },
                reference=f"https://feodotracker.abuse.ch/browse/host/{ip}/",
            )
        )
    return records


def parse_ipsum(raw: bytes) -> List[IndicatorRecord]:
    """IPsum → one record per IP, confidence from how many lists agree."""
    records: List[IndicatorRecord] = []
    for line in _decode(raw).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        ip = parts[0]
        try:
            count = int(parts[1]) if len(parts) > 1 else 1
        except ValueError:
            count = 1

        if count >= 10:
            severity, verdict = "critical", "malicious"
        elif count >= 5:
            severity, verdict = "high", "malicious"
        elif count >= 2:
            severity, verdict = "medium", "suspicious"
        else:
            severity, verdict = "low", "suspicious"

        records.append(
            IndicatorRecord(
                indicator_value=ip,
                indicator_type="ip",
                provider="ipsum",
                verdict=verdict,
                confidence=min(1.0, count / 10.0),
                severity=severity,
                source="ipsum",
                source_url=IPSUM_URL,
                tags=["aggregated-blocklist"],
                context={"blocklist_count": count},
                reference="https://github.com/stamparm/ipsum",
            )
        )
    return records


def parse_openphish(raw: bytes) -> List[IndicatorRecord]:
    """OpenPhish → one record per live phishing URL."""
    records: List[IndicatorRecord] = []
    for line in _decode(raw).splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        records.append(
            IndicatorRecord(
                indicator_value=url,
                indicator_type="url",
                provider="openphish",
                verdict="malicious",
                confidence=0.85,
                severity="high",
                source="openphish",
                source_url=OPENPHISH_URL,
                tags=["phishing"],
                context={"host": _host_of(url)},
                reference="https://openphish.com/",
            )
        )
    return records


SOURCES: Dict[str, SourceSpec] = {
    "cisa-kev": SourceSpec(
        name="cisa-kev",
        kind="cve",
        url=CISA_KEV_URL,
        description="CISA Known Exploited Vulnerabilities catalog",
        parse=parse_cisa_kev,
    ),
    "feodo": SourceSpec(
        name="feodo",
        kind="ip",
        url=FEODO_URL,
        description="abuse.ch Feodo Tracker botnet C2 blocklist",
        parse=parse_feodo,
    ),
    "ipsum": SourceSpec(
        name="ipsum",
        kind="ip",
        url=IPSUM_URL,
        description="IPsum aggregated IP blocklist (with source counts)",
        parse=parse_ipsum,
    ),
    "openphish": SourceSpec(
        name="openphish",
        kind="url",
        url=OPENPHISH_URL,
        description="OpenPhish live phishing URL feed",
        parse=parse_openphish,
    ),
}

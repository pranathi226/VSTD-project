"""
Reputation & threat-intelligence API integrations.

* Google Safe Browsing  — malware / phishing verdicts for a URL
* VirusTotal            — aggregated multi-engine reputation for a URL
* URLhaus (abuse.ch)    — malware distribution URL database (no key required)
* AbuseIPDB             — IP reputation for the resolved host address

API keys are read exclusively from environment-backed settings and are never
hardcoded. Missing keys, rate limits, timeouts and upstream outages are handled
explicitly; a provider that cannot be queried is reported as ``unavailable``
rather than producing fabricated verdicts.
"""

from __future__ import annotations

import base64
import ipaddress
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ..config import settings
from .base import BaseScanner, ScannerOutput, NormalizedFinding
from .external import _score_from_findings, _risk_level_for_score

_UA = "VSTD-URL-Scanner/1.0"


def _host_of(target: str) -> str:
    return target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]


def _normalized_url(target: str) -> str:
    return target if target.startswith("http") else f"https://{target}"


def _resolve_ip(host: str) -> Optional[str]:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def _unavailable(name: str, target: str, start: float, reason: str) -> ScannerOutput:
    return ScannerOutput(
        scanner_name=name, target=target, status="unavailable",
        raw_output=reason, parsed_result={"available": False, "reason": reason},
        findings=[], threat_score=0.0, risk_level="Informational",
        duration_seconds=time.time() - start, error_message=reason,
    )


class SafeBrowsingScanner(BaseScanner):
    name = "safebrowsing"
    description = "Google Safe Browsing reputation lookup"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY
        if not api_key:
            return _unavailable(self.name, target, start,
                                "GOOGLE_SAFE_BROWSING_API_KEY is not configured; lookup skipped.")
        url = _normalized_url(target)
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = {
            "client": {"clientId": "vstd-url-scanner", "clientVersion": settings.APP_VERSION},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        findings: List[NormalizedFinding] = []
        try:
            async with httpx.AsyncClient(timeout=settings.REPUTATION_API_TIMEOUT_SECONDS) as client:
                resp = await client.post(endpoint, json=payload)
            if resp.status_code == 429:
                return _unavailable(self.name, target, start, "Google Safe Browsing rate limit exceeded.")
            if resp.status_code >= 400:
                return _unavailable(self.name, target, start,
                                    f"Google Safe Browsing returned HTTP {resp.status_code}.")
            data = resp.json()
        except httpx.TimeoutException:
            return _unavailable(self.name, target, start, "Google Safe Browsing request timed out.")
        except Exception as exc:
            return _unavailable(self.name, target, start, f"Google Safe Browsing error: {exc}")

        matches = data.get("matches", []) or []
        for match in matches:
            ttype = match.get("threatType", "THREAT")
            findings.append(NormalizedFinding(
                title=f"Google Safe Browsing: {ttype}",
                description=f"The URL '{url}' is flagged by Google Safe Browsing as {ttype}.",
                severity="Critical", confidence="Confirmed", category="Reputation",
                affected_endpoint=url, evidence={"threat_type": ttype, "platform": match.get("platformType")},
                remediation="Block access to this URL and investigate the hosting infrastructure.",
                references=["https://transparencyreport.google.com/safe-browsing/search"],
            ))
        score = _score_from_findings(findings)
        return ScannerOutput(
            scanner_name=self.name, target=url, status="completed",
            raw_output=f"Safe Browsing matches: {len(matches)}",
            parsed_result={"matches": matches}, findings=findings,
            threat_score=score, risk_level=_risk_level_for_score(score),
            duration_seconds=time.time() - start,
        )


class VirusTotalScanner(BaseScanner):
    name = "virustotal"
    description = "VirusTotal URL reputation lookup"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        api_key = (options or {}).get("api_key") or settings.VIRUSTOTAL_API_KEY
        if not api_key:
            return _unavailable(self.name, target, start,
                                "VIRUSTOTAL_API_KEY is not configured; lookup skipped.")
        url = _normalized_url(target)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": api_key}
        findings: List[NormalizedFinding] = []
        try:
            async with httpx.AsyncClient(timeout=settings.REPUTATION_API_TIMEOUT_SECONDS) as client:
                resp = await client.get(endpoint, headers=headers)
            if resp.status_code == 429:
                return _unavailable(self.name, target, start, "VirusTotal rate limit exceeded.")
            if resp.status_code == 404:
                return ScannerOutput(
                    scanner_name=self.name, target=url, status="completed",
                    raw_output="URL not present in VirusTotal dataset.",
                    parsed_result={"found": False}, findings=[],
                    threat_score=0.0, risk_level="Informational",
                    duration_seconds=time.time() - start,
                )
            if resp.status_code >= 400:
                return _unavailable(self.name, target, start, f"VirusTotal returned HTTP {resp.status_code}.")
            data = resp.json()
        except httpx.TimeoutException:
            return _unavailable(self.name, target, start, "VirusTotal request timed out.")
        except Exception as exc:
            return _unavailable(self.name, target, start, f"VirusTotal error: {exc}")

        stats = (((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        if malicious or suspicious:
            severity = "Critical" if malicious >= 5 else ("High" if malicious else "Medium")
            findings.append(NormalizedFinding(
                title=f"VirusTotal: {malicious} malicious / {suspicious} suspicious detections",
                description=f"{malicious} engines flagged '{url}' as malicious and {suspicious} as suspicious.",
                severity=severity, confidence="High", category="Reputation",
                affected_endpoint=url, evidence={"stats": stats},
                remediation="Block the URL and review the flagged content.",
                references=[f"https://www.virustotal.com/gui/url/{url_id}"],
            ))
        score = _score_from_findings(findings)
        return ScannerOutput(
            scanner_name=self.name, target=url, status="completed",
            raw_output=f"malicious={malicious} suspicious={suspicious}",
            parsed_result={"stats": stats, "found": True}, findings=findings,
            threat_score=score, risk_level=_risk_level_for_score(score),
            duration_seconds=time.time() - start,
        )


class URLhausScanner(BaseScanner):
    name = "urlhaus"
    description = "URLhaus (abuse.ch) malware URL database lookup"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        url = _normalized_url(target)
        endpoint = f"{settings.URLHAUS_API_URL.rstrip('/')}/url/"
        findings: List[NormalizedFinding] = []
        try:
            async with httpx.AsyncClient(timeout=settings.REPUTATION_API_TIMEOUT_SECONDS) as client:
                resp = await client.post(endpoint, data={"url": url})
            if resp.status_code >= 400:
                return _unavailable(self.name, target, start, f"URLhaus returned HTTP {resp.status_code}.")
            data = resp.json()
        except httpx.TimeoutException:
            return _unavailable(self.name, target, start, "URLhaus request timed out.")
        except Exception as exc:
            return _unavailable(self.name, target, start, f"URLhaus error: {exc}")

        status = data.get("query_status", "")
        if status == "ok" and data.get("url_status") in ("online", "offline"):
            findings.append(NormalizedFinding(
                title="URLhaus: URL present in malware distribution database",
                description=f"URLhaus lists '{url}' as {data.get('url_status')} "
                            f"(threat: {data.get('threat', 'malware')}).",
                severity="Critical", confidence="Confirmed", category="Reputation",
                affected_endpoint=url,
                evidence={"threat": data.get("threat"), "tags": data.get("tags"),
                          "url_status": data.get("url_status")},
                remediation="Block the URL and remove any associated payloads.",
                references=["https://urlhaus.abuse.ch/"],
            ))
        score = _score_from_findings(findings)
        return ScannerOutput(
            scanner_name=self.name, target=url, status="completed",
            raw_output=f"URLhaus status: {status}",
            parsed_result={"query_status": status, "data": data}, findings=findings,
            threat_score=score, risk_level=_risk_level_for_score(score),
            duration_seconds=time.time() - start,
        )


class AbuseIPDBScanner(BaseScanner):
    name = "abuseipdb"
    description = "AbuseIPDB host IP reputation lookup"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        api_key = settings.ABUSEIPDB_API_KEY
        if not api_key:
            return _unavailable(self.name, target, start,
                                "ABUSEIPDB_API_KEY is not configured; lookup skipped.")
        host = _host_of(target)
        ip = _resolve_ip(host)
        if not ip:
            return _unavailable(self.name, target, start, f"Could not resolve '{host}' to an IP address.")
        findings: List[NormalizedFinding] = []
        try:
            async with httpx.AsyncClient(timeout=settings.REPUTATION_API_TIMEOUT_SECONDS) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                    headers={"Key": api_key, "Accept": "application/json"},
                )
            if resp.status_code == 429:
                return _unavailable(self.name, target, start, "AbuseIPDB rate limit exceeded.")
            if resp.status_code >= 400:
                return _unavailable(self.name, target, start, f"AbuseIPDB returned HTTP {resp.status_code}.")
            data = (resp.json() or {}).get("data", {})
        except httpx.TimeoutException:
            return _unavailable(self.name, target, start, "AbuseIPDB request timed out.")
        except Exception as exc:
            return _unavailable(self.name, target, start, f"AbuseIPDB error: {exc}")

        score_val = int(data.get("abuseConfidenceScore", 0))
        if score_val >= 25:
            severity = "Critical" if score_val >= 75 else ("High" if score_val >= 50 else "Medium")
            findings.append(NormalizedFinding(
                title=f"AbuseIPDB: IP {ip} abuse confidence {score_val}%",
                description=f"AbuseIPDB reports an abuse confidence score of {score_val}% for {ip} "
                            f"({data.get('totalReports', 0)} reports).",
                severity=severity, confidence="High", category="Reputation",
                affected_endpoint=ip, evidence={"abuse_confidence_score": score_val,
                                                "total_reports": data.get("totalReports"),
                                                "country": data.get("countryCode")},
                remediation="Investigate the hosting IP and consider blocking it.",
                references=[f"https://www.abuseipdb.com/check/{ip}"],
            ))
        score = _score_from_findings(findings)
        return ScannerOutput(
            scanner_name=self.name, target=ip, status="completed",
            raw_output=f"AbuseIPDB confidence={score_val}%",
            parsed_result={"data": data}, findings=findings,
            threat_score=score, risk_level=_risk_level_for_score(score),
            duration_seconds=time.time() - start,
        )


REPUTATION_SCANNERS = [SafeBrowsingScanner, VirusTotalScanner, URLhausScanner, AbuseIPDBScanner]

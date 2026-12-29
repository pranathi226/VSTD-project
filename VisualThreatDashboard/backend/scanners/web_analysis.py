"""
In-process website security analysis.

These checks run entirely in Python (no external binaries) so the platform
always produces real, evidence-backed findings even when third-party scanners
are unavailable. All checks use ordinary GET requests and are non-destructive.

Covers:
* Security header analysis with baseline comparison
* HTTPS enforcement / plaintext exposure
* TLS certificate validation & expiration
* Cookie security flags
* CORS misconfiguration
* HTTP response anomalies & technology disclosure
* Open directory listing detection
* Sensitive information exposure
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import httpx

from .base import BaseScanner, ScannerOutput, NormalizedFinding
from .external import _score_from_findings, _risk_level_for_score

# Baseline of security headers that a hardened site should return.
_SECURITY_HEADERS: Dict[str, Dict[str, Any]] = {
    "strict-transport-security": {
        "title": "Missing HTTP Strict Transport Security (HSTS)",
        "severity": "Medium", "cwe": "CWE-319",
        "remediation": "Return 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    },
    "content-security-policy": {
        "title": "Missing Content-Security-Policy (CSP)",
        "severity": "Medium", "cwe": "CWE-1021",
        "remediation": "Define a Content-Security-Policy that restricts script/style sources.",
    },
    "x-content-type-options": {
        "title": "Missing X-Content-Type-Options",
        "severity": "Low", "cwe": "CWE-693",
        "remediation": "Return 'X-Content-Type-Options: nosniff'.",
    },
    "x-frame-options": {
        "title": "Missing X-Frame-Options / frame-ancestors",
        "severity": "Low", "cwe": "CWE-1021",
        "remediation": "Return 'X-Frame-Options: DENY' (or a CSP frame-ancestors directive).",
    },
    "referrer-policy": {
        "title": "Missing Referrer-Policy",
        "severity": "Low", "cwe": "CWE-200",
        "remediation": "Return 'Referrer-Policy: strict-origin-when-cross-origin'.",
    },
    "permissions-policy": {
        "title": "Missing Permissions-Policy",
        "severity": "Informational", "cwe": "CWE-693",
        "remediation": "Return a Permissions-Policy restricting powerful browser features.",
    },
}

# Small, non-destructive probe list for common exposed artifacts.
_SENSITIVE_PATHS: List[Tuple[str, str, str]] = [
    ("/.git/HEAD", "Exposed Git repository metadata", "High"),
    ("/.env", "Exposed environment configuration file", "Critical"),
    ("/.ds_store", "Exposed .DS_Store file", "Low"),
    ("/server-status", "Exposed Apache server-status page", "Medium"),
    ("/phpinfo.php", "Exposed PHP info page", "Medium"),
    ("/backup.zip", "Exposed backup archive", "High"),
]

_UA = "VSTD-URL-Scanner/1.0 (+authorized security assessment)"


def _tls_certificate_check(host: str, port: int = 443, timeout: float = 8.0) -> Dict[str, Any]:
    """Retrieve and validate the peer certificate without trusting it."""
    import os
    import tempfile

    result: Dict[str, Any] = {"checked": True}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["protocol"] = ssock.version()
                cipher = ssock.cipher()
                result["cipher"] = cipher[0] if cipher else None
                der = ssock.getpeercert(binary_form=True)

                # Decode the DER certificate via a temporary PEM file.
                decoded = ssl._ssl._test_decode_cert  # type: ignore[attr-defined]
                with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as fh:
                    fh.write(ssl.DER_cert_to_PEM_cert(der).encode())
                    tmp_path = fh.name
                try:
                    cert = decoded(tmp_path)
                    result["subject"] = {x[0][0]: x[0][1] for x in cert.get("subject", [])}
                    result["issuer"] = {x[0][0]: x[0][1] for x in cert.get("issuer", [])}
                    result["notAfter"] = cert.get("notAfter")
                    result["subjectAltName"] = cert.get("subjectAltName", [])
                finally:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

        # Independent trust + hostname verification.
        vctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as s2:
                with vctx.wrap_socket(s2, server_hostname=host):
                    result["trusted"] = True
        except Exception as ve:
            result["trusted"] = False
            result["verification_error"] = str(ve)
    except Exception as exc:
        result["error"] = str(exc)
    return result


class WebAnalysisScanner(BaseScanner):
    name = "web_analysis"
    description = "In-process website security analysis (headers, TLS, cookies, CORS, exposure)"

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        options = options or {}
        url = target if target.startswith("http") else f"https://{target}"
        parts = urlsplit(url)
        host = parts.hostname or target
        port = parts.port or (443 if parts.scheme == "https" else 80)

        findings: List[NormalizedFinding] = []
        parsed: Dict[str, Any] = {"url": url, "checks": {}}
        raw_lines: List[str] = [f"=== In-Process Web Security Analysis: {url} ==="]

        timeout = float(options.get("http_timeout", 12.0))

        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=True, verify=False,
            headers={"User-Agent": _UA},
        ) as client:
            # 1. Primary fetch
            resp = None
            try:
                resp = await client.get(url)
            except Exception as exc:
                raw_lines.append(f"[!] Primary request failed: {exc}")

            if resp is not None:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                parsed["checks"]["status_code"] = resp.status_code
                parsed["checks"]["final_url"] = str(resp.url)
                parsed["checks"]["server"] = headers.get("server")
                raw_lines.append(f"[HTTP] {resp.status_code} {resp.reason_phrase} — final URL {resp.url}")

                # 1a. Security headers (baseline comparison)
                missing = []
                for header, meta in _SECURITY_HEADERS.items():
                    if header not in headers:
                        missing.append(header)
                        findings.append(NormalizedFinding(
                            title=meta["title"],
                            description=f"The response did not include the '{header}' security header.",
                            severity=meta["severity"], confidence="Confirmed",
                            category="Security Headers", cwe_id=meta["cwe"],
                            affected_endpoint=str(resp.url),
                            evidence={"missing_header": header},
                            remediation=meta["remediation"],
                        ))
                parsed["checks"]["missing_headers"] = missing

                # 1b. Technology / version disclosure
                disclosure = {}
                for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
                    if h in headers:
                        disclosure[h] = headers[h]
                if disclosure:
                    parsed["checks"]["technology_disclosure"] = disclosure
                    has_version = any(any(ch.isdigit() for ch in v) for v in disclosure.values())
                    findings.append(NormalizedFinding(
                        title="Software version disclosed in HTTP headers",
                        description="Response headers disclose server/technology details: "
                                    + ", ".join(f"{k}={v}" for k, v in disclosure.items()),
                        severity="Low" if has_version else "Informational",
                        confidence="Confirmed", category="Information Disclosure",
                        cwe_id="CWE-200", affected_endpoint=str(resp.url),
                        evidence=disclosure,
                        remediation="Suppress or obfuscate version banners in server headers.",
                    ))

                # 1c. Cookie security
                cookie_issues = []
                for cookie in resp.headers.get_list("set-cookie"):
                    lower = cookie.lower()
                    name = cookie.split("=", 1)[0].strip()
                    problems = []
                    if "secure" not in lower:
                        problems.append("missing Secure")
                    if "httponly" not in lower:
                        problems.append("missing HttpOnly")
                    if "samesite" not in lower:
                        problems.append("missing SameSite")
                    if problems:
                        cookie_issues.append({"cookie": name, "issues": problems})
                parsed["checks"]["cookie_issues"] = cookie_issues
                for ci in cookie_issues:
                    findings.append(NormalizedFinding(
                        title=f"Insecure cookie attributes: {ci['cookie']}",
                        description=f"Cookie '{ci['cookie']}' is set without: {', '.join(ci['issues'])}.",
                        severity="Medium", confidence="Confirmed", category="Session Security",
                        cwe_id="CWE-1004", affected_endpoint=str(resp.url),
                        evidence=ci,
                        remediation="Set Secure, HttpOnly and SameSite attributes on all session cookies.",
                    ))

                # 1d. Open directory listing
                if "index of /" in (resp.text[:4000].lower() if resp.text else ""):
                    findings.append(NormalizedFinding(
                        title="Directory listing enabled",
                        description="The server returned an auto-generated directory index.",
                        severity="Medium", confidence="Confirmed", category="Information Disclosure",
                        cwe_id="CWE-548", affected_endpoint=str(resp.url),
                        remediation="Disable directory listing (Options -Indexes / autoindex off).",
                    ))

                # 1e. CORS misconfiguration
                try:
                    cors_resp = await client.get(url, headers={"Origin": "https://evil.example"})
                    acao = cors_resp.headers.get("access-control-allow-origin")
                    acac = cors_resp.headers.get("access-control-allow-credentials", "").lower()
                    parsed["checks"]["cors"] = {"acao": acao, "acac": acac}
                    if acao in ("*", "https://evil.example") and acac == "true":
                        findings.append(NormalizedFinding(
                            title="Permissive CORS policy with credentials",
                            description="The server reflects arbitrary origins and allows credentials.",
                            severity="High", confidence="Confirmed", category="CORS Misconfiguration",
                            cwe_id="CWE-942", affected_endpoint=str(resp.url),
                            evidence={"access-control-allow-origin": acao,
                                      "access-control-allow-credentials": acac},
                            remediation="Restrict Access-Control-Allow-Origin to a trusted allowlist.",
                        ))
                    elif acao == "*":
                        findings.append(NormalizedFinding(
                            title="Wildcard CORS policy",
                            description="The server allows any origin ('*') in CORS responses.",
                            severity="Low", confidence="Confirmed", category="CORS Misconfiguration",
                            cwe_id="CWE-942", affected_endpoint=str(resp.url),
                            evidence={"access-control-allow-origin": acao},
                            remediation="Restrict Access-Control-Allow-Origin to trusted origins.",
                        ))
                except Exception:
                    pass

                # 1f. Sensitive information exposure
                for path, title, severity in _SENSITIVE_PATHS:
                    try:
                        probe = await client.get(urljoin(url, path))
                        if probe.status_code == 200 and len(probe.content) > 0:
                            # Ignore soft-404s that return the homepage.
                            if probe.text.strip() == resp.text.strip():
                                continue
                            findings.append(NormalizedFinding(
                                title=title,
                                description=f"'{path}' returned HTTP 200 and appears to exist.",
                                severity=severity, confidence="High", category="Information Disclosure",
                                cwe_id="CWE-538", affected_endpoint=urljoin(url, path),
                                evidence={"path": path, "status": probe.status_code,
                                          "content_length": len(probe.content)},
                                remediation="Remove or restrict access to the exposed resource.",
                            ))
                    except Exception:
                        continue

            # 2. HTTPS enforcement
            if parts.scheme == "https":
                http_url = f"http://{host}" + (f":{parts.port}" if parts.port else "")
                try:
                    http_resp = await client.get(http_url)
                    final = str(http_resp.url)
                    parsed["checks"]["https_enforced"] = final.startswith("https://")
                    if not final.startswith("https://"):
                        findings.append(NormalizedFinding(
                            title="HTTPS not enforced",
                            description="Plaintext HTTP is served without redirecting to HTTPS.",
                            severity="High", confidence="Confirmed", category="Transport Security",
                            cwe_id="CWE-319", affected_endpoint=http_url,
                            evidence={"final_url": final},
                            remediation="Redirect all HTTP traffic to HTTPS with a 301 redirect.",
                        ))
                except Exception as exc:
                    raw_lines.append(f"[!] HTTP enforcement check failed: {exc}")

        # 3. TLS certificate validation (run in a thread)
        if parts.scheme == "https":
            try:
                loop = asyncio.get_event_loop()
                cert = await loop.run_in_executor(None, _tls_certificate_check, host, port)
                parsed["checks"]["tls"] = cert
                raw_lines.append(f"[TLS] protocol={cert.get('protocol')} cipher={cert.get('cipher')}")
                if cert.get("error"):
                    findings.append(NormalizedFinding(
                        title="TLS connection failed",
                        description=f"Could not establish a TLS session with {host}:{port}: {cert['error']}",
                        severity="High", confidence="Confirmed", category="TLS Security",
                        affected_endpoint=f"{host}:{port}",
                        remediation="Ensure a valid TLS certificate is served on this endpoint.",
                    ))
                else:
                    if cert.get("trusted") is False:
                        findings.append(NormalizedFinding(
                            title="Untrusted TLS certificate",
                            description=f"Certificate validation failed: {cert.get('verification_error')}",
                            severity="High", confidence="Confirmed", category="TLS Security",
                            cwe_id="CWE-295", affected_endpoint=f"{host}:{port}",
                            evidence={"verification_error": cert.get("verification_error")},
                            remediation="Install a trusted, correctly chained certificate matching the hostname.",
                        ))
                    not_after = cert.get("notAfter")
                    if not_after:
                        try:
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (expiry - datetime.now(timezone.utc)).days
                            raw_lines.append(f"[TLS] expires in {days_left} days ({not_after})")
                            if days_left < 0:
                                findings.append(NormalizedFinding(
                                    title="Expired TLS certificate",
                                    description=f"Certificate expired {abs(days_left)} days ago ({not_after}).",
                                    severity="Critical", confidence="Confirmed", category="TLS Security",
                                    cwe_id="CWE-298", affected_endpoint=f"{host}:{port}",
                                    evidence={"notAfter": not_after},
                                    remediation="Renew the TLS certificate immediately.",
                                ))
                            elif days_left < 30:
                                findings.append(NormalizedFinding(
                                    title="TLS certificate expiring soon",
                                    description=f"Certificate expires in {days_left} days ({not_after}).",
                                    severity="Medium", confidence="Confirmed", category="TLS Security",
                                    affected_endpoint=f"{host}:{port}",
                                    evidence={"days_remaining": days_left},
                                    remediation="Schedule certificate renewal before expiry.",
                                ))
                        except ValueError:
                            pass
            except Exception as exc:
                raw_lines.append(f"[!] TLS check failed: {exc}")

        score = _score_from_findings(findings)
        return ScannerOutput(
            scanner_name=self.name,
            target=url,
            status="completed",
            raw_output="\n".join(raw_lines),
            parsed_result=parsed,
            findings=findings,
            threat_score=score,
            risk_level=_risk_level_for_score(score),
            duration_seconds=time.time() - start,
        )

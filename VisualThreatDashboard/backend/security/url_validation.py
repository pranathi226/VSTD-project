"""
RFC-compliant URL validation & normalization with SSRF hardening.

Used by the URL Security Scanner to turn a user-supplied URL into a single,
canonical form (unique per URL) and to reject targets that would reach
internal infrastructure.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Optional, List
from urllib.parse import urlsplit, urlunsplit, quote

from ..config import settings
from .target_validation import (
    is_ip_private_or_restricted,
    _METADATA_IPS,
    _DOMAIN_REGEX,
)

_ALLOWED_SCHEMES = {"http", "https"}
_MAX_URL_LENGTH = 2048
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Reserved / non-routable hostnames that must never be scanned.
_BLOCKED_HOST_SUFFIXES = (
    ".local", ".internal", ".localdomain", ".home.arpa",
)
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain"}


@dataclass
class NormalizedURL:
    original: str
    normalized: str
    scheme: str
    host: str            # ASCII / punycode host
    display_host: str    # original (unicode) host
    port: Optional[int]
    path: str
    query: str
    domain: str

    @property
    def base_url(self) -> str:
        """Scheme + host (+ port) with no path — the scan origin."""
        port = "" if self.port in (None, 80 if self.scheme == "http" else 443) else f":{self.port}"
        return f"{self.scheme}://{self.host}{port}"


class URLValidationError(ValueError):
    """Raised when a submitted URL is malformed or violates scope policy."""


def _normalize_domain(host: str) -> str:
    """Lower-case and IDNA-encode a hostname, validating each label."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise URLValidationError("URL is missing a host.")
    # IDNA encode unicode hosts (e.g. münchen.de -> xn--mnchen-3ya.de)
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise URLValidationError(f"Invalid internationalized hostname: '{host}'.")
    if len(ascii_host) > 253:
        raise URLValidationError("Hostname exceeds maximum length.")
    for label in ascii_host.split("."):
        if not _LABEL_RE.match(label):
            raise URLValidationError(f"Invalid hostname label: '{label}'.")
    return ascii_host


def normalize_url(raw_url: str) -> NormalizedURL:
    """
    Parse and canonicalize a user-supplied URL.

    Guarantees an https/http URL with a lower-cased, IDNA-encoded host, an
    explicit path, stripped default ports and credentials, and no fragment.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise URLValidationError("URL must be a non-empty string.")

    raw = raw_url.strip()
    if len(raw) > _MAX_URL_LENGTH:
        raise URLValidationError(f"URL exceeds the maximum length of {_MAX_URL_LENGTH} characters.")
    if any(ch in raw for ch in ("\n", "\r", "\t", " ")):
        raise URLValidationError("URL must not contain whitespace or control characters.")

    # Default to HTTPS when no scheme is supplied.
    if "://" not in raw:
        raw = "https://" + raw

    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise URLValidationError(f"Could not parse URL: {exc}.")

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme '{scheme}'. Only http and https are allowed."
        )

    if "@" in parts.netloc:
        raise URLValidationError("Credentials embedded in URLs are not permitted.")

    if parts.hostname is None:
        raise URLValidationError("URL is missing a host.")

    display_host = parts.hostname
    host = _normalize_domain(display_host)

    # Port handling
    try:
        port = parts.port
    except ValueError:
        raise URLValidationError("Invalid port in URL.")
    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("Port must be between 1 and 65535.")

    # Path / query hardening
    path = parts.path or "/"
    path = quote(path, safe="/%:@&=+$,;~-._!()*'")
    query = quote(parts.query, safe="=&?/:@%+$,;~-._!()*'")

    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"

    normalized = urlunsplit((scheme, netloc, path, query, ""))

    return NormalizedURL(
        original=raw_url.strip(),
        normalized=normalized,
        scheme=scheme,
        host=host,
        display_host=display_host,
        port=port,
        path=path,
        query=query,
        domain=host,
    )


def resolve_host_ips(host: str) -> List[str]:
    """Resolve a host to the set of IP addresses it points at."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return []
    return sorted({info[4][0] for info in infos})


def enforce_ssrf_policy(url: NormalizedURL, allow_private_in_dev: bool = True) -> List[str]:
    """
    Enforce SSRF restrictions on an already-normalized URL.

    Blocks loopback/private/link-local/metadata targets and reserved hostnames.
    Returns the resolved IP list on success. Raises URLValidationError otherwise.
    """
    dev_override = settings.ENV in ("development", "testing") and allow_private_in_dev

    host = url.host
    if host in _BLOCKED_HOSTS or any(host.endswith(s) for s in _BLOCKED_HOST_SUFFIXES):
        if not dev_override:
            raise URLValidationError(f"Target host '{host}' is a reserved/internal hostname.")

    # Direct IP target
    try:
        ip = ipaddress.ip_address(host)
        if str(ip) in _METADATA_IPS:
            raise URLValidationError("Cloud metadata endpoints are always blocked.")
        if is_ip_private_or_restricted(str(ip)) and not dev_override:
            raise URLValidationError(f"Target IP '{host}' is private or restricted.")
        return [str(ip)]
    except ValueError:
        pass

    # Domain must be syntactically valid
    if not _DOMAIN_REGEX.match(host):
        raise URLValidationError(f"'{host}' is not a valid domain name.")

    ips = resolve_host_ips(host)
    if not ips:
        raise URLValidationError(f"DNS resolution failed for '{host}'.")

    for r_ip in ips:
        if r_ip in _METADATA_IPS:
            raise URLValidationError(
                f"SSRF protection: '{host}' resolves to cloud metadata IP ({r_ip})."
            )
        if is_ip_private_or_restricted(r_ip) and not dev_override:
            raise URLValidationError(
                f"SSRF protection: '{host}' resolves to private/restricted IP ({r_ip})."
            )
    return ips


def normalize_and_validate_url(
    raw_url: str,
    allow_private_in_dev: bool = True,
) -> tuple[NormalizedURL, List[str]]:
    """Normalize then enforce SSRF policy. Returns (NormalizedURL, resolved IPs)."""
    url = normalize_url(raw_url)
    ips = enforce_ssrf_policy(url, allow_private_in_dev=allow_private_in_dev)
    return url, ips

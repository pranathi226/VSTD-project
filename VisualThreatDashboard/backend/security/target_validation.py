"""
Target Validation & SSRF Protection.

Prevents SSRF by validating targets against:
- Private IPv4/IPv6 ranges (RFC 1918, RFC 4193, etc.)
- Loopback addresses (127.0.0.0/8, ::1)
- Link-local addresses (169.254.0.0/16, fe80::/10)
- Cloud metadata service endpoints (169.254.169.254)
- Hostname resolution checks (resolves hostname and checks resolved IP)
- CIDR validation and target scope authorization checks
"""

import ipaddress
import re
import socket
from typing import Optional, List

from sqlalchemy.orm import Session

from ..config import settings


# Domain regex matching standard FQDNs
_DOMAIN_REGEX = re.compile(
    r"^(?:"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}"
    r")$"
)

# Known cloud metadata IP endpoints
_METADATA_IPS = {
    "169.254.169.254",  # AWS / GCP / Azure metadata
    "100.100.100.200",  # Alibaba Cloud metadata
}


def is_ip_private_or_restricted(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, or metadata endpoint."""
    if ip_str in _METADATA_IPS:
        return True

    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return True


def sanitize_and_validate_target(
    target: str,
    db: Optional[Session] = None,
    allow_private_in_dev: bool = True
) -> str:
    """
    Validate target string, perform DNS resolution check, and guard against SSRF.

    Raises ValueError if target is invalid or violates SSRF restrictions.
    """
    target = target.strip().lower()

    if not target:
        raise ValueError("Target cannot be empty.")

    # Remove protocol prefix if present
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    target = target.split("/")[0].split(":")[0]  # strip path and port

    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(target)
        is_ip = True
        ip_str = str(ip_obj)
    except ValueError:
        ip_str = ""

    if is_ip:
        # Cloud metadata endpoints are always blocked (even in development)
        if ip_str in _METADATA_IPS:
            raise ValueError(
                f"Restricted target: '{target}' is a cloud metadata endpoint."
            )
        if is_ip_private_or_restricted(ip_str):
            if not (settings.ENV in ("development", "testing") and allow_private_in_dev):
                raise ValueError(f"Restricted target: '{target}' is a private or restricted IP address.")
    else:
        # Validate domain format
        if not _DOMAIN_REGEX.match(target):
            raise ValueError(f"Invalid target format: '{target}'. Must be a valid domain or IP address.")

        # DNS resolution check for SSRF protection
        try:
            resolved_addrs = socket.getaddrinfo(target, None)
            resolved_ips = {addr[4][0] for addr in resolved_addrs}
        except socket.gaierror:
            raise ValueError(f"DNS resolution failed for domain: '{target}'.")

        for r_ip in resolved_ips:
            if r_ip in _METADATA_IPS:
                raise ValueError(
                    f"SSRF Protection: Domain '{target}' resolves to cloud metadata IP ({r_ip})."
                )
            if is_ip_private_or_restricted(r_ip):
                if not (settings.ENV in ("development", "testing") and allow_private_in_dev):
                    raise ValueError(
                        f"SSRF Protection: Domain '{target}' resolves to private/restricted IP ({r_ip})."
                    )

    # Optional Target Authorization check against database
    if settings.REQUIRE_TARGET_AUTHORIZATION and db is not None:
        from ..models import AuthorizedTarget
        auth_target = (
            db.query(AuthorizedTarget)
            .filter(
                AuthorizedTarget.target_expression == target,
                AuthorizedTarget.is_active == True,
            )
            .first()
        )
        if not auth_target:
            raise ValueError(f"Target '{target}' is not explicitly authorized for scanning.")

    return target

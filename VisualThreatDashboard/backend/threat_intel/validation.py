"""
Validation and false-positive filtering for ingested threat indicators.

"Accuracy" here means: the value must be structurally valid for its claimed
type, must not be a non-routable / private address, and — for aggregated feeds
— must be corroborated by a minimum number of independent sources.
"""

import ipaddress
import re
from typing import Iterable, List, Optional, Tuple

# Mirrors the ThreatIndicator.indicator_value column width.
MAX_VALUE_LENGTH = 255

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def classify_indicator(value: str) -> Optional[str]:
    """Best-effort classification: ip | domain | url | hash | cve | None."""
    if not value:
        return None
    v = value.strip()
    if _CVE_RE.match(v):
        return "cve"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if _HASH_RE.match(v):
        return "hash"
    if _DOMAIN_RE.match(v):
        return "domain"
    return None


def is_public_ip(value: str) -> bool:
    """False for private, loopback, link-local, multicast, reserved or unspecified."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_indicator(
    value: str,
    expected_type: str,
    allowlist: Optional[Iterable[str]] = None,
) -> Tuple[bool, str]:
    """Return (ok, reason). ``reason`` explains a rejection when not ok."""
    if not value or not value.strip():
        return False, "empty_value"

    v = value.strip()
    if len(v) > MAX_VALUE_LENGTH:
        return False, "value_too_long"
    if allowlist and v.lower() in set(allowlist):
        return False, "allowlisted"

    inferred = classify_indicator(v)
    if inferred is None:
        return False, "unrecognized_format"

    if expected_type == "ip":
        if inferred != "ip":
            return False, "type_mismatch"
        if not is_public_ip(v):
            return False, "non_public_ip"
    elif expected_type in ("domain", "url", "hash", "cve"):
        if inferred != expected_type:
            return False, "type_mismatch"

    return True, "ok"


def filter_records(
    records: List,
    *,
    min_confidence: float,
    min_sources: int,
    allowlist: Optional[Iterable[str]] = None,
) -> Tuple[List, dict]:
    """Apply validation + false-positive filters.

    Returns ``(accepted, rejection_counts)``. ``rejection_counts`` maps a
    machine-readable reason to how many records it removed.
    """
    accepted: List = []
    rejected: dict = {}
    seen: set = set()

    def _reject(reason: str) -> None:
        rejected[reason] = rejected.get(reason, 0) + 1

    for rec in records:
        if rec.indicator_value in seen:
            _reject("duplicate_in_payload")
            continue
        seen.add(rec.indicator_value)

        ok, reason = validate_indicator(rec.indicator_value, rec.indicator_type, allowlist)
        if not ok:
            _reject(reason)
            continue

        if float(rec.confidence or 0.0) < min_confidence:
            _reject("low_confidence")
            continue

        # Aggregated feeds publish how many independent blocklists agree; a
        # single-source hit is the classic false positive.
        contributing = rec.context.get("blocklist_count")
        if contributing is not None and int(contributing) < min_sources:
            _reject("insufficient_sources")
            continue

        accepted.append(rec)

    return accepted, rejected

"""
Threat-intelligence ingestor — fetch, validate, store and report.

One sync cycle, per source:

1. **Fetch** the upstream payload with a bounded timeout and an explicit
   User-Agent (``_fetch``). Any non-2xx response raises, so an error page can
   never be parsed as threat data.
2. **Integrity check** — SHA-256 the exact bytes received (``_sha256``). If the
   digest is identical to the previous sync the payload is treated as
   ``unchanged`` and re-ingestion is skipped, which both proves the data is
   bit-for-bit unaltered and avoids needless work.
3. **Parse** strictly via the source's parser — malformed payloads raise.
4. **Filter** for accuracy and false positives (``validation.filter_records``).
5. **Store** through the shared IOC path (``store.bulk_upsert``) so external and
   local observations dedupe and escalate consistently.
6. **Record** sync state on the ``ThreatFeedSource`` row and return the newly
   created indicators for real-time push.
"""

import hashlib
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

import httpx
from sqlalchemy.orm import Session

from ..config import settings
from ..models import ThreatFeedSource
from .sources import SOURCES, SourceSpec
from .store import bulk_upsert, serialize_indicator
from .validation import filter_records

logger = logging.getLogger(__name__)

# Identify ourselves; some feeds reject requests without a User-Agent.
_USER_AGENT = "VSTD-ThreatFeed/2.0 (+https://localhost; threat-intel ingestion)"

_MAX_ERROR_LEN = 500


@dataclass
class SourceSyncResult:
    """Outcome of a single source sync (mirrors the persisted source row)."""

    source: str
    status: str  # ok | unchanged | error | skipped
    fetched: int = 0
    accepted: int = 0
    rejected: int = 0
    created: int = 0
    merged: int = 0
    latency_ms: float = 0.0
    sha256: Optional[str] = None
    error: Optional[str] = None
    new_indicators: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d.pop("new_indicators", None)
        return d


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _fetch(url: str, timeout: float) -> bytes:
    """Download an upstream feed. Raises on transport errors or non-2xx."""
    headers = {"User-Agent": _USER_AGENT, "Accept": "*/*"}
    with httpx.Client(
        timeout=timeout, follow_redirects=True, headers=headers
    ) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.content


def ensure_source_rows(
    db: Session, sources: Optional[Sequence[str]] = None
) -> Dict[str, ThreatFeedSource]:
    """Create/refresh a ``ThreatFeedSource`` row for every configured source.

    Rows are keyed by name and updated in place, so sync state survives restarts.
    """
    names = list(sources if sources is not None else settings.THREAT_FEED_SOURCES)
    rows: Dict[str, ThreatFeedSource] = {}

    for name in names:
        spec = SOURCES.get(name)
        if spec is None:
            logger.warning("Unknown threat-feed source configured: %s", name)
            continue
        row = db.query(ThreatFeedSource).filter(ThreatFeedSource.name == name).first()
        if row is None:
            row = ThreatFeedSource(
                name=spec.name,
                kind=spec.kind,
                url=spec.url,
                enabled=True,
                last_status="pending",
            )
            db.add(row)
        else:
            # Keep metadata in sync with the code-defined spec.
            row.kind = spec.kind
            row.url = spec.url
            row.enabled = True
        rows[name] = row

    db.commit()
    return rows


def _record_source_state(
    row: ThreatFeedSource,
    result: SourceSyncResult,
) -> None:
    now = datetime.now(timezone.utc)
    row.last_sync_at = now
    row.last_status = result.status
    row.last_latency_ms = result.latency_ms
    row.last_fetched_count = result.fetched
    row.last_accepted_count = result.accepted
    row.last_rejected_count = result.rejected
    row.last_error = result.error
    row.total_syncs = int(row.total_syncs or 0) + 1

    if result.status == "error":
        row.consecutive_errors = int(row.consecutive_errors or 0) + 1
    else:
        row.consecutive_errors = 0

    if result.status == "ok":
        row.last_payload_sha256 = result.sha256
        row.total_accepted = int(row.total_accepted or 0) + result.created


def ingest_source(
    db: Session,
    spec: SourceSpec,
    *,
    timeout: Optional[float] = None,
    min_confidence: Optional[float] = None,
    min_sources: Optional[int] = None,
    allowlist: Optional[Sequence[str]] = None,
) -> SourceSyncResult:
    """Fetch, validate and store a single source. Never raises to the caller."""
    timeout = settings.THREAT_FEED_TIMEOUT_SECONDS if timeout is None else timeout
    min_confidence = (
        settings.THREAT_FEED_MIN_CONFIDENCE
        if min_confidence is None
        else min_confidence
    )
    min_sources = settings.THREAT_FEED_MIN_SOURCES if min_sources is None else min_sources
    allowlist = settings.THREAT_FEED_ALLOWLIST if allowlist is None else allowlist

    row = db.query(ThreatFeedSource).filter(ThreatFeedSource.name == spec.name).first()
    if row is None:
        row = ThreatFeedSource(
            name=spec.name, kind=spec.kind, url=spec.url, enabled=True, last_status="pending"
        )
        db.add(row)
        db.flush()

    started = time.perf_counter()
    try:
        raw = _fetch(spec.url, timeout)
    except Exception as exc:  # transport / HTTP error — record and move on
        result = SourceSyncResult(
            source=spec.name,
            status="error",
            latency_ms=round((time.perf_counter() - started) * 1000.0, 1),
            error=str(exc)[:_MAX_ERROR_LEN],
        )
        _record_source_state(row, result)
        db.commit()
        logger.warning("Threat feed %s fetch failed: %s", spec.name, exc)
        return result

    latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
    digest = _sha256(raw)

    # ── Data-integrity / unchanged short-circuit ──
    if row.last_status in ("ok", "unchanged") and row.last_payload_sha256 == digest:
        result = SourceSyncResult(
            source=spec.name, status="unchanged", sha256=digest, latency_ms=latency_ms
        )
        _record_source_state(row, result)
        db.commit()
        return result

    # ── Strict parse + validation + store ──
    try:
        records = spec.parse(raw)
        accepted, rejections = filter_records(
            records,
            min_confidence=min_confidence,
            min_sources=min_sources,
            allowlist=allowlist,
        )
        created, merged = bulk_upsert(db, accepted)
        new_indicators = [serialize_indicator(ind) for ind in created]
        result = SourceSyncResult(
            source=spec.name,
            status="ok",
            fetched=len(records),
            accepted=len(accepted),
            rejected=len(records) - len(accepted),
            created=len(created),
            merged=merged,
            latency_ms=latency_ms,
            sha256=digest,
            new_indicators=new_indicators,
        )
        if rejections:
            logger.info("Threat feed %s filtered %s", spec.name, rejections)
    except Exception as exc:
        db.rollback()
        result = SourceSyncResult(
            source=spec.name,
            status="error",
            latency_ms=latency_ms,
            sha256=digest,
            error=str(exc)[:_MAX_ERROR_LEN],
        )
        _record_source_state(row, result)
        db.commit()
        logger.warning("Threat feed %s parse/store failed: %s", spec.name, exc)
        return result

    _record_source_state(row, result)
    db.commit()
    logger.info(
        "Threat feed %s: %d fetched, %d accepted, %d new, %.0f ms",
        spec.name,
        result.fetched,
        result.accepted,
        result.created,
        latency_ms,
    )
    return result


def ingest_all(
    db: Session, sources: Optional[Sequence[str]] = None
) -> dict:
    """Run one full sync cycle across every enabled source.

    Returns ``{"results": [SourceSyncResult, ...], "new_indicators": [...]}``.
    A failure in one source never stops the others.
    """
    names = list(sources if sources is not None else settings.THREAT_FEED_SOURCES)
    ensure_source_rows(db, names)

    results: List[SourceSyncResult] = []
    new_indicators: List[dict] = []

    for name in names:
        spec = SOURCES.get(name)
        if spec is None:
            continue
        result = ingest_source(db, spec)
        results.append(result)
        new_indicators.extend(result.new_indicators)

    return {"results": results, "new_indicators": new_indicators}

"""
Shared IOC store — the single write path for the ``threat_indicators`` table.

Both the local scan pipeline and the external threat-intelligence ingestor write
through here, so deduplication, verdict escalation, severity and source
attribution stay consistent no matter which subsystem observed the indicator.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..models import ThreatIndicator

# Higher rank wins when two observations disagree about an indicator.
VERDICT_RANK = {"unknown": 0, "harmless": 1, "suspicious": 2, "malicious": 3}

VERDICT_BY_SEVERITY = {
    "critical": "malicious",
    "high": "malicious",
    "medium": "suspicious",
    "low": "harmless",
    "info": "unknown",
}

# SQLite caps bound parameters; prefetch in chunks to stay well under any limit.
_PREFETCH_CHUNK = 500


def verdict_for_severity(severity: Optional[str]) -> str:
    return VERDICT_BY_SEVERITY.get((severity or "").lower(), "unknown")


@dataclass
class IndicatorRecord:
    """A normalized indicator observation, ready to be stored."""

    indicator_value: str
    indicator_type: str
    provider: str
    verdict: str
    confidence: float
    severity: Optional[str] = None
    source: Optional[str] = None
    reference: Optional[str] = None
    source_url: Optional[str] = None
    observed_at: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)


def _evidence(rec: IndicatorRecord) -> Dict[str, Any]:
    ev: Dict[str, Any] = {"observations": 1}
    if rec.severity:
        ev["severity"] = rec.severity
    if rec.reference:
        ev["reference"] = rec.reference
    if rec.source_url:
        ev["source_url"] = rec.source_url
    if rec.observed_at:
        ev["observed_at"] = rec.observed_at
    if rec.tags:
        ev["tags"] = list(dict.fromkeys(rec.tags))
    if rec.context:
        ev["context"] = dict(rec.context)
    if rec.source:
        ev["sources"] = [rec.source]
        ev["source_count"] = 1
    if rec.evidence:
        ev["last"] = rec.evidence
    return ev


def _merge_into(ind: ThreatIndicator, rec: IndicatorRecord) -> None:
    """Fold a new observation into an existing indicator row."""
    if VERDICT_RANK.get(rec.verdict, 0) > VERDICT_RANK.get(ind.verdict, 0):
        ind.verdict = rec.verdict
        if rec.provider:
            ind.provider = rec.provider  # the source that established the verdict

    ind.confidence = max(float(ind.confidence or 0.0), float(rec.confidence or 0.0))

    ev = dict(ind.raw_evidence or {})
    if rec.severity:
        ev["severity"] = rec.severity
    if rec.reference:
        ev["reference"] = rec.reference
    if rec.source_url:
        ev["source_url"] = rec.source_url
    if rec.observed_at:
        ev["observed_at"] = rec.observed_at
    if rec.tags:
        ev["tags"] = list(dict.fromkeys(list(ev.get("tags") or []) + list(rec.tags)))
    if rec.context:
        ctx = dict(ev.get("context") or {})
        ctx.update(rec.context)
        ev["context"] = ctx
    if rec.source:
        sources = list(ev.get("sources") or [])
        if rec.source not in sources:
            sources.append(rec.source)
        ev["sources"] = sources
        ev["source_count"] = len(sources)
    if rec.evidence:
        ev["last"] = rec.evidence
    ev["observations"] = int(ev.get("observations", 0)) + 1
    ind.raw_evidence = ev
    ind.last_updated = datetime.now(timezone.utc)


def upsert_indicator(db: Session, rec: IndicatorRecord) -> Tuple[ThreatIndicator, bool]:
    """Insert or merge a single indicator. Returns (indicator, created)."""
    existing = (
        db.query(ThreatIndicator)
        .filter(ThreatIndicator.indicator_value == rec.indicator_value)
        .first()
    )
    if existing is None:
        ind = ThreatIndicator(
            indicator_value=rec.indicator_value,
            indicator_type=rec.indicator_type,
            provider=rec.provider,
            verdict=rec.verdict,
            confidence=rec.confidence,
            raw_evidence=_evidence(rec),
        )
        db.add(ind)
        db.flush()
        return ind, True

    _merge_into(existing, rec)
    db.flush()
    return existing, False


def bulk_upsert(
    db: Session, records: List[IndicatorRecord]
) -> Tuple[List[ThreatIndicator], int]:
    """Insert or merge many indicators in one pass.

    Prefetches existing rows in chunks (instead of one query per record) so a
    full sync of several thousand indicators stays fast. Returns the newly
    created indicators (for real-time push) and the count of merged ones.
    """
    values = list({r.indicator_value for r in records})
    existing: Dict[str, ThreatIndicator] = {}
    for i in range(0, len(values), _PREFETCH_CHUNK):
        chunk = values[i : i + _PREFETCH_CHUNK]
        for row in (
            db.query(ThreatIndicator)
            .filter(ThreatIndicator.indicator_value.in_(chunk))
            .all()
        ):
            existing[row.indicator_value] = row

    created: List[ThreatIndicator] = []
    merged = 0
    for rec in records:
        ind = existing.get(rec.indicator_value)
        if ind is None:
            ind = ThreatIndicator(
                indicator_value=rec.indicator_value,
                indicator_type=rec.indicator_type,
                provider=rec.provider,
                verdict=rec.verdict,
                confidence=rec.confidence,
                raw_evidence=_evidence(rec),
            )
            db.add(ind)
            existing[rec.indicator_value] = ind
            created.append(ind)
        else:
            _merge_into(ind, rec)
            merged += 1

    db.flush()
    return created, merged


def serialize_indicator(ind: ThreatIndicator) -> Dict[str, Any]:
    """Full-context JSON view of an indicator for the live feed / API."""
    ev = ind.raw_evidence or {}
    return {
        "id": ind.id,
        "indicator_value": ind.indicator_value,
        "indicator_type": ind.indicator_type,
        "provider": ind.provider,
        "verdict": ind.verdict,
        "confidence": round(float(ind.confidence or 0.0), 4),
        "severity": ev.get("severity"),
        "sources": ev.get("sources", []),
        "source_count": ev.get("source_count", 0),
        "tags": ev.get("tags", []),
        "reference": ev.get("reference"),
        "observed_at": ev.get("observed_at"),
        "context": ev.get("context", {}),
        "last_updated": ind.last_updated.isoformat() if ind.last_updated else None,
    }

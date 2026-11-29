"""
Live threat-intelligence ingestion package.

Public surface
--------------
``SOURCES``          registry of verified, key-free upstream feeds
``IndicatorRecord``  normalized observation passed to the shared IOC store
``ingest_source``    sync one source end-to-end
``ingest_all``       sync every enabled source in one cycle
``ensure_source_rows`` seed/refresh the ``threat_feed_sources`` table
``serialize_indicator`` full-context JSON view for the API / live feed
"""

from .ingestor import (
    ensure_source_rows,
    ingest_all,
    ingest_source,
    SourceSyncResult,
)
from .sources import SOURCES, SourceSpec
from .store import (
    IndicatorRecord,
    bulk_upsert,
    serialize_indicator,
    upsert_indicator,
    verdict_for_severity,
)

__all__ = [
    "SOURCES",
    "SourceSpec",
    "IndicatorRecord",
    "SourceSyncResult",
    "ingest_source",
    "ingest_all",
    "ensure_source_rows",
    "upsert_indicator",
    "bulk_upsert",
    "serialize_indicator",
    "verdict_for_severity",
]

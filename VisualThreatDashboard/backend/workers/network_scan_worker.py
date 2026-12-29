"""
Authorized network-scan worker.

Runs discovery cycles on a fixed interval in the background **only** when
explicitly opted in (``NETWORK_SCAN_ENABLED=true``) AND an operator has defined
an authorized target scope (``NETWORK_SCAN_TARGET_ALLOWLIST``). With either
missing the worker stays inert — nothing is ever swept unattended. Each cycle is
serialised through an ``asyncio.Lock`` so a manual request can never overlap an
in-flight cycle.

Started from the FastAPI lifespan; never started under the testing profile.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from ..config import settings
from ..scanners.network_discovery import authorized_networks
from ..services.network_scan_service import run_cycle, reconcile_stale_runs


class NetworkScanWorker:
    """Background driver for the authorized network scanner."""

    def __init__(self) -> None:
        # Authorized scanning only: requires an explicit opt-in AND a non-empty
        # target allowlist. With no configured scope nothing runs unattended.
        self.enabled: bool = (
            settings.NETWORK_SCAN_ENABLED
            and settings.ENV != "testing"
            and bool(authorized_networks())
        )
        self.interval: int = max(60, int(settings.NETWORK_SCAN_INTERVAL_SECONDS))
        self._task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()
        self._running = False
        self.started_at: Optional[datetime] = None
        self.last_run_at: Optional[datetime] = None
        self.last_run_id: Optional[int] = None
        self.last_error: Optional[str] = None
        self.cycles: int = 0

    # ── lifecycle ──

    def start(self) -> None:
        if not self.enabled or self._task is not None:
            return
        try:
            reconciled = reconcile_stale_runs()
            if reconciled:
                print(f"[NETSCAN] reconciled {reconciled} interrupted run(s) from a previous process")
        except Exception as exc:  # reconciliation is best-effort
            print(f"[NETSCAN] startup reconciliation skipped: {exc}")
        self.started_at = datetime.now(timezone.utc)
        self._task = asyncio.create_task(self._loop(), name="network-scan-worker")
        print(
            f"[NETSCAN] autonomous worker started — interval={self.interval}s "
            f"sync_on_start={settings.NETWORK_SCAN_SYNC_ON_START} "
            f"max_hosts={settings.NETWORK_SCAN_MAX_HOSTS}"
        )

    async def stop(self) -> None:
        if self._task is None:
            return
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        self._task = None

    # ── execution ──

    async def _loop(self) -> None:
        if settings.NETWORK_SCAN_SYNC_ON_START:
            await self.run_once(trigger="auto")
        while True:
            await asyncio.sleep(self.interval)
            await self.run_once(trigger="auto")

    async def run_once(self, trigger: str = "auto") -> Optional[int]:
        """Run a single cycle, returning the run id (or None if skipped)."""
        if self._running:
            return None
        async with self._lock:
            self._running = True
            try:
                run = await run_cycle(trigger=trigger)
                self.last_run_id = run.id
                self.last_run_at = datetime.now(timezone.utc)
                self.cycles += 1
                self.last_error = run.error_message
                print(
                    f"[NETSCAN] cycle #{run.id} ({trigger}) {run.status} — "
                    f"subnets={run.subnets} hosts={run.hosts_discovered} "
                    f"services={run.services_found} findings={run.findings_count} "
                    f"ai={run.ai_status}"
                    + (f" error={run.error_message}" if run.error_message else "")
                )
                return run.id
            except Exception as exc:  # never let the loop die
                self.last_error = str(exc)
                print(f"[NETSCAN] cycle error: {exc}")
                return None
            finally:
                self._running = False

    # ── introspection ──

    def status(self) -> Dict[str, Any]:
        next_run = None
        if self.enabled and self.last_run_at is not None:
            next_run = (self.last_run_at + timedelta(seconds=self.interval)).isoformat()
        return {
            "enabled": self.enabled,
            "running": self._running,
            "authorized_targets": [str(n) for n in authorized_networks()],
            "interval_seconds": self.interval,
            "sync_on_start": settings.NETWORK_SCAN_SYNC_ON_START,
            "cycles": self.cycles,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "last_run_id": self.last_run_id,
            "last_error": self.last_error,
            "next_run_at": next_run,
            "max_hosts": settings.NETWORK_SCAN_MAX_HOSTS,
            "ports": settings.NETWORK_SCAN_PORTS,
            "ai_enabled": settings.AI_ASSESSMENT_ENABLED and bool(settings.GEMINI_API_KEY),
            "ai_model": settings.GEMINI_MODEL,
        }


network_scan_worker = NetworkScanWorker()

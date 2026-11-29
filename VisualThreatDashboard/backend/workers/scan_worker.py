"""
Scan Job Worker — Async queue manager for executing scan tasks with concurrency limits.
"""

import asyncio
from typing import Dict, Any, Optional

from ..config import settings
from ..services.scanner import dispatch_scan


class ScanWorkerManager:
    def __init__(self):
        self.max_concurrent = settings.MAX_CONCURRENT_SCANS
        self.semaphore = asyncio.Semaphore(self.max_concurrent)
        self.active_jobs: Dict[int, asyncio.Task] = {}

    async def execute_job(self, job_id: int, tool: str, target: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute scan under concurrency semaphore."""
        async with self.semaphore:
            return await dispatch_scan(tool, target, options)


scan_worker_manager = ScanWorkerManager()

"""
Background job management for scans.

Deliberately mirrors the JobManager pattern already used by Engine 1 for load
tests: same lifecycle, same in-memory store, same polling shape. Matching the
existing design means the frontend's polling code is almost identical for both
engines, and a reader of the codebase meets one pattern rather than two.

Job state is in memory, which is fine for a single-node demo and means a backend
restart clears running jobs. The API reports a missing job as 404 so the
frontend can reset cleanly rather than polling forever.
"""
from __future__ import annotations

import asyncio
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .scan import ScanConfig, ScanResult, Scanner


@dataclass
class ScanJob:
    id: str
    config: ScanConfig
    status: str = "queued"        # queued | running | completed | failed
    phase: str = "queued"
    started_at: float | None = None
    finished_at: float | None = None
    result: ScanResult | None = None
    error: str | None = None
    _thread: threading.Thread | None = field(default=None, repr=False)

    PHASE_ORDER = ["discover", "baseline", "stress", "probe_loaded", "recover", "analyse"]

    @property
    def progress(self) -> float:
        if self.status in ("completed", "failed"):
            return 1.0
        if self.phase in self.PHASE_ORDER:
            return round((self.PHASE_ORDER.index(self.phase) + 1) / (len(self.PHASE_ORDER) + 1), 2)
        return 0.0

    def snapshot(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "id": self.id,
            "url": self.config.url,
            "status": self.status,
            "phase": self.phase,
            "progress": self.progress,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_s": round((self.finished_at or time.time()) - self.started_at, 1)
            if self.started_at
            else 0.0,
        }
        if self.result is not None:
            base.update(self.result.to_dict())
            # the job's own status is authoritative over the result's
            base["status"] = self.status
        return base


class ScanManager:
    def __init__(self) -> None:
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def create(self, config: ScanConfig) -> ScanJob:
        job = ScanJob(id=uuid.uuid4().hex[:12], config=config)
        with self._lock:
            self._jobs[job.id] = job

        def _run() -> None:
            job.status = "running"
            job.started_at = time.time()
            try:
                scanner = Scanner(
                    config,
                    on_phase=lambda p: setattr(job, "phase", p),
                )
                # Each job owns its event loop; the scan is async internally but
                # the manager's interface stays synchronous, matching Engine 1.
                job.result = asyncio.run(scanner.run())
                job.status = job.result.status
                job.error = job.result.error
            except Exception as exc:  # noqa: BLE001
                job.status = "failed"
                job.error = f"{type(exc).__name__}: {exc}"
            finally:
                job.phase = "done"
                job.finished_at = time.time()

        job._thread = threading.Thread(target=_run, daemon=True)
        job._thread.start()
        return job

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "id": j.id,
                    "url": j.config.url,
                    "status": j.status,
                    "started_at": j.started_at,
                    "findings": len(j.result.findings) if j.result else 0,
                }
                for j in self._jobs.values()
            ]


manager = ScanManager()

"""
Background job management for scans.

Deliberately mirrors the JobManager pattern already used by Engine 1 for load
tests: same lifecycle, same in-memory store, same polling shape. Matching the
existing design means the frontend's polling code is almost identical for both
engines, and a reader of the codebase meets one pattern rather than two.

Job state is in memory, which is fine for a single-node demo and means a backend
restart clears running jobs. The API reports a missing job as 404 so the
frontend can reset cleanly rather than polling forever.

Three limits keep a long-running backend well behaved:

  * at most ENGINE2_MAX_CONCURRENT_SCANS scans run at once (default 4), because
    every differential scan generates load and two of them against one target
    would spoil each other's measurements;
  * a running scan can be stopped, which removes its load immediately;
  * only the most recent ENGINE2_MAX_KEPT_SCANS finished scans are kept
    (default 100), so memory does not grow without bound.
"""
from __future__ import annotations

import asyncio
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .scan import ScanConfig, ScanResult, Scanner


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except ValueError:
        return default


MAX_CONCURRENT_SCANS = _env_int("ENGINE2_MAX_CONCURRENT_SCANS", 4)
MAX_KEPT_SCANS = _env_int("ENGINE2_MAX_KEPT_SCANS", 100)


class TooManyScans(Exception):
    """The limit on simultaneously running scans has been reached."""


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
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)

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
            active = sum(1 for j in self._jobs.values() if j.status in ("queued", "running"))
            if active >= MAX_CONCURRENT_SCANS:
                raise TooManyScans(
                    f"{active} scans are already running (limit {MAX_CONCURRENT_SCANS}). "
                    "Wait for one to finish or stop it."
                )
            self._prune()
            self._jobs[job.id] = job

        def _run() -> None:
            job.status = "running"
            job.started_at = time.time()
            try:
                scanner = Scanner(
                    config,
                    on_phase=lambda p: setattr(job, "phase", p),
                    should_stop=job._stop.is_set,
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

    def _prune(self) -> None:
        """Drop the oldest finished scans beyond the retention limit. Caller holds the lock."""
        finished = [j for j in self._jobs.values() if j.status in ("completed", "failed")]
        excess = len(finished) - (MAX_KEPT_SCANS - 1)
        if excess > 0:
            for old in sorted(finished, key=lambda j: j.finished_at or 0.0)[:excess]:
                self._jobs.pop(old.id, None)

    def stop(self, job_id: str) -> bool:
        """Ask a running scan to stop. Returns False when it is not running."""
        job = self.get(job_id)
        if not job or job.status not in ("queued", "running"):
            return False
        job._stop.set()
        return True

    def stop_all(self, wait_seconds: float = 0.0) -> None:
        """Stop every running scan - used on shutdown and by the tests."""
        with self._lock:
            jobs = list(self._jobs.values())
        for job in jobs:
            job._stop.set()
        deadline = time.time() + wait_seconds
        for job in jobs:
            if job._thread is not None and wait_seconds > 0:
                job._thread.join(max(0.0, deadline - time.time()))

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

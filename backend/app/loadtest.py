"""
Background-job manager for load tests.

Each job launches Locust headless in its own working directory, driven by the
``locustfile.py`` in this package. Job state lives in memory (fine for the demo);
results are read live from the CSV Locust streams to disk, so the frontend can
poll a running job and watch the capacity graph fill in.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import analysis

APP_DIR = os.path.dirname(os.path.abspath(__file__))
LOCUSTFILE = os.path.join(APP_DIR, "locustfile.py")
RUNS_DIR = os.path.join(APP_DIR, "..", "runs")
def _resolve_locust() -> list[str]:
    """
    Locate the Locust executable.

    An earlier version hard-coded ``os.path.join(sys.prefix, "bin", "locust")``,
    which only holds when Locust was installed into the same virtualenv that is
    running this process. Outside a venv - or with a system or user-level
    install - that path does not exist and every job fails with a bare
    "No such file or directory", which reads like a bug in the target rather
    than a misconfiguration here.

    Resolution order:
      1. the current environment's bin directory (correct inside a venv)
      2. whatever is on PATH
      3. ``python -m locust`` - always works when Locust is importable at all
    """
    candidate = os.path.join(sys.prefix, "bin", "locust")
    if os.path.exists(candidate):
        return [candidate]

    found = shutil.which("locust")
    if found:
        return [found]

    # Guaranteed to work if the package is installed for this interpreter.
    return [sys.executable, "-m", "locust"]


LOCUST_CMD = _resolve_locust()


# Demo-safe default ramp. The plan targets 100 -> 100k users; reaching the top
# of that range needs distributed Locust workers, so the API lets callers
# override this per run. These defaults are gentle enough for a single machine
# and a site you're authorized to test.
DEFAULT_STAGES = [
    {"users": 10, "spawn_rate": 5, "duration": 15},
    {"users": 25, "spawn_rate": 5, "duration": 15},
    {"users": 50, "spawn_rate": 10, "duration": 15},
    {"users": 100, "spawn_rate": 10, "duration": 15},
    {"users": 200, "spawn_rate": 20, "duration": 15},
]


@dataclass
class Job:
    id: str
    url: str
    host: str
    path: str
    stages: list
    status: str = "queued"          # queued | running | completed | failed | stopped
    error: str | None = None
    started_at: float | None = None
    finished_at: float | None = None
    workdir: str = ""
    _process: subprocess.Popen | None = field(default=None, repr=False)

    @property
    def history_path(self) -> str:
        return os.path.join(self.workdir, "history_stats_history.csv")

    @property
    def total_duration(self) -> int:
        return sum(int(s["duration"]) for s in self.stages)

    def elapsed(self) -> float:
        if not self.started_at:
            return 0.0
        end = self.finished_at or time.time()
        return max(0.0, end - self.started_at)


def split_host_path(url: str) -> tuple[str, str]:
    """example.com/foo -> ("http://example.com", "/foo")."""
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    host = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path or "/"
    return host, path


class JobManager:
    def __init__(self):
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        os.makedirs(RUNS_DIR, exist_ok=True)

    def create(self, url: str, stages: list | None) -> Job:
        job_id = uuid.uuid4().hex[:12]
        host, path = split_host_path(url)
        workdir = os.path.join(RUNS_DIR, job_id)
        os.makedirs(workdir, exist_ok=True)
        job = Job(
            id=job_id,
            url=url,
            host=host,
            path=path,
            stages=stages or DEFAULT_STAGES,
            workdir=workdir,
        )
        with self._lock:
            self._jobs[job_id] = job
        threading.Thread(target=self._run, args=(job,), daemon=True).start()
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def stop(self, job_id: str) -> bool:
        job = self.get(job_id)
        if not job or job.status != "running" or not job._process:
            return False
        job._process.terminate()
        job.status = "stopped"
        job.finished_at = time.time()
        return True

    def _run(self, job: Job) -> None:
        env = dict(os.environ)
        env["LOAD_STAGES"] = json.dumps(job.stages)
        env["TARGET_PATH"] = job.path

        cmd = [
            *LOCUST_CMD,
            "-f", LOCUSTFILE,
            "--headless",
            "--host", job.host,
            "--csv", os.path.join(job.workdir, "history"),
            "--csv-full-history",
            "--loglevel", "WARNING",
            "--stop-timeout", "5",
            # Locust defaults to exiting 1 if any request failed. Here failing
            # requests are the finding, not a malfunction: a run that pushes the
            # target past its breaking point would otherwise report as "failed".
            # Target errors surface through error_rate / breaking_point instead,
            # leaving the exit code to mean "the harness itself broke".
            "--exit-code-on-error", "0",
        ]

        job.status = "running"
        job.started_at = time.time()
        try:
            with open(os.path.join(job.workdir, "locust.log"), "w") as logf:
                job._process = subprocess.Popen(
                    cmd, cwd=job.workdir, env=env, stdout=logf, stderr=subprocess.STDOUT
                )
                returncode = job._process.wait()

            if job.status == "stopped":
                return  # user-initiated stop; leave state as-is
            if returncode == 0:
                job.status = "completed"
            else:
                job.status = "failed"
                job.error = f"locust exited with code {returncode} (see locust.log)"
        except Exception as exc:  # noqa: BLE001 - surface any launch failure to the API
            job.status = "failed"
            job.error = str(exc)
        finally:
            if not job.finished_at:
                job.finished_at = time.time()

    def snapshot(self, job: Job) -> dict:
        """Status + whatever results exist so far (live or final)."""
        stage_levels = {int(s["users"]) for s in job.stages}
        result = analysis.analyze(job.history_path, stage_levels)
        progress = 0.0
        if job.total_duration:
            progress = min(1.0, job.elapsed() / job.total_duration)
        if job.status in ("completed", "stopped", "failed"):
            progress = 1.0

        current_users = None
        if result["timeseries"]:
            current_users = result["timeseries"][-1]["users"]

        return {
            "id": job.id,
            "url": job.url,
            "host": job.host,
            "path": job.path,
            "status": job.status,
            "error": job.error,
            "progress": round(progress, 3),
            "elapsed_s": round(job.elapsed(), 1),
            "total_duration_s": job.total_duration,
            "current_users": current_users,
            "configured_stages": job.stages,
            **result,
        }


manager = JobManager()

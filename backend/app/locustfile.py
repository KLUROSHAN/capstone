"""
Locust load definition for the capacity engine.

The backend launches this file in headless mode and controls the ramp via two
environment variables so a single locustfile can serve every job:

  LOAD_STAGES  JSON list of stages, each {"users": int, "spawn_rate": float,
               "duration": int(seconds)}. The StagesShape walks through them in
               order and stops the test when the last stage's duration elapses.
  TARGET_PATH  The path hit on the target host (defaults to "/").

The target host itself is passed on the command line with --host, so nothing
about a specific target is hard-coded here.
"""
import json
import os

from locust import HttpUser, LoadTestShape, between, task


class WebsiteUser(HttpUser):
    # A little think-time so we model users, not a raw flood.
    wait_time = between(0.5, 2.0)

    @task
    def hit_target(self):
        path = os.getenv("TARGET_PATH", "/") or "/"
        # group_name keeps every request under one label so the "Aggregated"
        # row in the stats history reflects the whole test.
        self.client.get(path, name=path)


class StagesShape(LoadTestShape):
    """Drives the user count through the configured stages, then stops."""

    def __init__(self):
        super().__init__()
        raw = os.getenv("LOAD_STAGES", "[]")
        try:
            stages = json.loads(raw)
        except json.JSONDecodeError:
            stages = []

        self._compiled = []
        elapsed = 0
        for stage in stages:
            elapsed += int(stage["duration"])
            self._compiled.append(
                {
                    "end": elapsed,
                    "users": int(stage["users"]),
                    "spawn_rate": float(stage["spawn_rate"]),
                }
            )

    def tick(self):
        run_time = self.get_run_time()
        for stage in self._compiled:
            if run_time < stage["end"]:
                return (stage["users"], stage["spawn_rate"])
        # No stage matches -> past the end -> tell Locust to stop.
        return None

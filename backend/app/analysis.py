"""
Turns Locust's ``*_stats_history.csv`` into the capacity report:

  * a time series (one point per Locust reporting interval),
  * per-stage aggregates grouped by the concurrent-user count, and
  * the breaking point: the lowest user count at which the site starts failing.

Locust writes the history file continuously while the test runs, so this module
is safe to call mid-run to power a live-updating graph.
"""
from __future__ import annotations

import csv
import os
from typing import Optional


# Breaking-point thresholds. A stage "breaks" when either the error rate or the
# p95 latency crosses these lines relative to the calmest (first) stage.
ERROR_RATE_LIMIT = 0.05          # 5% of requests failing
LATENCY_BLOWUP_FACTOR = 4.0      # p95 latency 4x the baseline stage
# ...but only call a latency blow-up a "break" once it also clears this absolute
# floor. Stops trivially fast targets (7 ms vs 1 ms) reading as a failure.
LATENCY_ABS_FLOOR_MS = 200.0


def _to_float(value: str, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _read_aggregated_rows(history_path: str) -> list[dict]:
    """Return the 'Aggregated' rows from a Locust stats-history CSV."""
    if not os.path.exists(history_path):
        return []

    rows = []
    with open(history_path, newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            # Locust emits per-endpoint rows plus one "Aggregated" summary row
            # per interval; we only want the aggregate.
            if (row.get("Name") or "").strip() != "Aggregated":
                continue
            rows.append(row)
    return rows


def build_timeseries(history_path: str) -> list[dict]:
    """One clean point per reporting interval."""
    points = []
    for row in _read_aggregated_rows(history_path):
        # Locust's "Requests/s" is the TOTAL request rate (failures included),
        # and "Failures/s" is the failing subset -- so the error rate is the
        # ratio of the two, not failures over (requests + failures).
        rps = _to_float(row.get("Requests/s"))
        fps = _to_float(row.get("Failures/s"))
        error_rate = (fps / rps) if rps > 0 else 0.0
        error_rate = min(error_rate, 1.0)
        points.append(
            {
                "timestamp": int(_to_float(row.get("Timestamp"))),
                "users": int(_to_float(row.get("User Count"))),
                "rps": round(rps, 2),
                "failures_per_s": round(fps, 2),
                "error_rate": round(error_rate, 4),
                "median_ms": round(_to_float(row.get("Total Median Response Time")), 1),
                "p95_ms": round(_to_float(row.get("95%")), 1),
                "avg_ms": round(_to_float(row.get("Total Average Response Time")), 1),
            }
        )
    return points


def summarize_stages(
    timeseries: list[dict], stage_levels: Optional[set[int]] = None
) -> list[dict]:
    """
    Collapse the time series into one entry per concurrent-user level.

    ``stage_levels`` (the configured target user counts) filters out the
    intermediate user counts Locust passes through while spawning, so a ramp of
    0 -> 100 doesn't create bogus 37-user "stages". Intervals with no completed
    requests (pure spawn/idle ticks) are dropped so they can't drag latency to 0.
    """
    buckets: dict[int, list[dict]] = {}
    for point in timeseries:
        if point["users"] <= 0:
            continue
        if stage_levels is not None and point["users"] not in stage_levels:
            continue
        # Skip intervals where nothing completed (no throughput, no failures):
        # their 0 ms latency is an artifact of the reporting window, not a signal.
        if point["rps"] == 0 and point["failures_per_s"] == 0:
            continue
        buckets.setdefault(point["users"], []).append(point)

    stages = []
    for users in sorted(buckets):
        pts = buckets[users]
        n = len(pts)
        stages.append(
            {
                "users": users,
                "avg_rps": round(sum(p["rps"] for p in pts) / n, 2),
                "avg_error_rate": round(sum(p["error_rate"] for p in pts) / n, 4),
                "max_error_rate": round(max(p["error_rate"] for p in pts), 4),
                "median_ms": round(sum(p["median_ms"] for p in pts) / n, 1),
                "p95_ms": round(max(p["p95_ms"] for p in pts), 1),
            }
        )
    return stages


def find_breaking_point(stages: list[dict]) -> dict:
    """
    The breaking point is the lowest user level where the site starts failing:
    error rate above ERROR_RATE_LIMIT, or p95 latency more than
    LATENCY_BLOWUP_FACTOR times the calmest stage's p95.
    """
    if not stages:
        return {"reached": False, "users": None, "reason": "no data yet"}

    baseline_p95 = max(stages[0]["p95_ms"], 1.0)

    for stage in stages:
        if stage["max_error_rate"] > ERROR_RATE_LIMIT:
            return {
                "reached": True,
                "users": stage["users"],
                "reason": (
                    f"error rate hit {stage['max_error_rate'] * 100:.1f}% "
                    f"at {stage['users']} concurrent users"
                ),
            }
        if (
            stage["p95_ms"] > baseline_p95 * LATENCY_BLOWUP_FACTOR
            and stage["p95_ms"] > LATENCY_ABS_FLOOR_MS
        ):
            return {
                "reached": True,
                "users": stage["users"],
                "reason": (
                    f"p95 latency blew up to {stage['p95_ms']:.0f} ms "
                    f"({stage['p95_ms'] / baseline_p95:.1f}x baseline) "
                    f"at {stage['users']} concurrent users"
                ),
            }

    highest = stages[-1]["users"]
    return {
        "reached": False,
        "users": None,
        "reason": f"no breaking point up to {highest} concurrent users",
    }


def analyze(history_path: str, stage_levels: Optional[set[int]] = None) -> dict:
    timeseries = build_timeseries(history_path)
    stages = summarize_stages(timeseries, stage_levels)
    return {
        "timeseries": timeseries,
        "stages": stages,
        "breaking_point": find_breaking_point(stages),
    }

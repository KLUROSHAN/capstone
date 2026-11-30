"""
Load-phase evidence - did the load actually reach the target?

The first version of the scanner answered this with one number: the ratio of
median probe latency under load to median probe latency when idle, compared
against 1.5. An independent re-implementation of the method showed that this
indicator fails in both directions:

  * a flaw triggered by the number of requests in flight fires while response
    times stay flat (the load holds connections open on a slow endpoint and the
    probes are served as fast as ever), so the ratio says "no load" on a scan
    that found every flaw;
  * load aimed at a cheap page slows the probes down several-fold without ever
    building up requests in flight, so the ratio says "stressed" on a scan that
    could not have triggered anything.

So the ratio is kept as a reported hint and no longer decides anything. The
verdict comes from direct evidence, in this order:

  1. the target's own in-flight counter, when it exposes one (the X-Inflight
     response header by default): the level the probes actually saw. When the
     counter says the intended level was not held, that stands even if a
     finding or two appeared - the other checks were not reliably tested;
  2. without a counter, a security property that changed under load AND
     returned to baseline in the recovery pass: the load demonstrably reached
     the code that matters;
  3. otherwise nothing is known, and "no load-related findings" is reported as
     inconclusive rather than clean.

The second half of this module deals with a sampling problem found the same
way. The in-flight count of a loaded server is not constant: load connections
finish and restart, and for a moment the count dips. A probe that lands in a
dip sees normal behaviour, and with one probe per phase that is enough to miss
a flaw whose threshold was otherwise exceeded. Sending the suite several times
while the load is held, and keeping the anomalous observation when any pass
shows one, removes most of that luck.
"""
from __future__ import annotations

import statistics
from typing import Any

from .models import Observation

DEMONSTRATED = "demonstrated"
NOT_DEMONSTRATED = "not_demonstrated"
UNKNOWN = "unknown"

# Kept only as the wording threshold for the latency hint. It decides nothing.
LATENCY_HINT_RATIO = 1.5


def inflight_samples(passes: list[dict[str, Observation]], header: str = "x-inflight") -> list[int]:
    """Every in-flight value the target reported on a loaded-phase response."""
    values: list[int] = []
    for observations in passes:
        for obs in observations.values():
            raw = obs.header(header)
            if raw and raw.strip().isdigit():
                values.append(int(raw.strip()))
    return values


def median_latency(passes: list[dict[str, Observation]]) -> float | None:
    """Median response time across every probe that actually returned."""
    times = [o.elapsed_ms for observations in passes for o in observations.values() if o.ok and o.status]
    return statistics.median(times) if times else None


def merge_loaded_passes(
    calm: dict[str, Observation],
    passes: list[dict[str, Observation]],
) -> tuple[dict[str, Observation], dict[str, Any]]:
    """
    Collapse several loaded passes into one observation per probe.

    For each probe the observation kept is the one from the pass in which the
    differential rules found the most to report, and the first pass when none
    did. The rules themselves are reused rather than copied, so this can never
    drift from what the differ considers a change.

    Returns the merged observations and a small summary: how many probes showed
    an anomaly in any pass, and which of them showed nothing in the first pass
    (those are the ones a single-pass scan would have missed).
    """
    # Imported here: differ imports models, and keeping this module importable
    # without the full rule set keeps the unit tests for assess() light.
    from .differ import differential_findings

    if not passes:
        return {}, {"probes_with_anomaly": 0, "found_only_in_later_pass": {}}
    merged = dict(passes[0])
    best: dict[str, int] = {}
    first_pass: dict[str, int] = {}
    later: dict[str, int] = {}
    for number, observations in enumerate(passes, start=1):
        counts: dict[str, int] = {}
        for finding in differential_findings(calm, observations, None):
            if finding.probe_id:
                counts[finding.probe_id] = counts.get(finding.probe_id, 0) + 1
        if number == 1:
            first_pass = dict(counts)
        for probe_id, count in counts.items():
            if count > best.get(probe_id, 0):
                best[probe_id] = count
                merged[probe_id] = observations[probe_id]
                if number > 1 and probe_id not in first_pass:
                    later.setdefault(probe_id, number)
    return merged, {"probes_with_anomaly": len(best), "found_only_in_later_pass": later}


def assess(
    *,
    target_inflight: int,
    samples: list[int],
    server_peak: int | None = None,
    client: dict[str, Any] | None = None,
    confirmed_findings: int = 0,
    calm_ms: float | None = None,
    loaded_ms: float | None = None,
    load_path: str = "/",
    passes: int = 1,
    load_cut_short: bool = False,
) -> dict[str, Any]:
    """Build the load-evidence block that the API, the UI and the report all show."""
    ratio = round(loaded_ms / calm_ms, 2) if calm_ms and loaded_ms else None

    direct: dict[str, Any] | None = None
    if samples:
        direct = {
            "source": "target in-flight counter",
            "samples": len(samples),
            "min": min(samples),
            "median": statistics.median(samples),
            "max": max(samples),
            "server_peak": server_peak,
        }

    # The probe itself is one more request in flight when the target evaluates
    # its condition, hence the +1.
    counter_reached = bool(direct) and direct["median"] + 1 >= target_inflight

    # Order matters. A counter, when there is one, outranks inference: a single
    # finding shows the level was touched at some instant, not that it was held
    # while every other probe was sent.
    if load_cut_short and confirmed_findings == 0:
        verdict, basis = NOT_DEMONSTRATED, "load_cut_short"
        reason = ("the load generator hit its request or time limit and stopped before probing finished, "
                  "so part of the loaded pass was sent without load")
    elif counter_reached:
        verdict, basis = DEMONSTRATED, "direct_counter"
        reason = (f"the target reported a median of {direct['median']:g} requests in flight while it was "
                  f"being probed, against an intended level of {target_inflight}")
    elif direct:
        verdict, basis = NOT_DEMONSTRATED, "direct_counter"
        reason = (f"the target reported a median of only {direct['median']:g} requests in flight while it was "
                  f"being probed, against an intended level of {target_inflight}; the load on '{load_path}' "
                  "is not holding requests open")
        if confirmed_findings > 0:
            reason += (f". {confirmed_findings} finding{'s' if confirmed_findings != 1 else ''} appeared anyway, "
                       "so the level was touched at moments, but checks that found nothing were not "
                       "reliably tested")
    elif confirmed_findings > 0:
        verdict, basis = DEMONSTRATED, "recovered_change"
        reason = (f"{confirmed_findings} security propert{'y' if confirmed_findings == 1 else 'ies'} changed under "
                  "load and returned to baseline afterwards, so the load reached the code that matters")
    else:
        verdict, basis = UNKNOWN, "no_counter"
        reason = ("the target exposes no in-flight counter and nothing changed under load, so there is no "
                  "direct evidence either way")

    if ratio is None:
        hint = "no latency comparison available"
    elif ratio >= LATENCY_HINT_RATIO:
        hint = (f"probes were {ratio}x slower under load; this suggests pressure but does not show that any "
                "particular threshold was reached")
    else:
        hint = (f"probe latency was essentially unchanged ({ratio}x); this does not show the load was "
                "ineffective, because a server can hold many requests in flight without slowing down")

    return {
        "verdict": verdict,
        "basis": basis,
        "reason": reason,
        "target_inflight": target_inflight,
        "direct": direct,
        "client": client,
        "confirmed_findings": confirmed_findings,
        "loaded_passes": passes,
        "latency": {
            "calm_median_ms": round(calm_ms, 1) if calm_ms is not None else None,
            "loaded_median_ms": round(loaded_ms, 1) if loaded_ms is not None else None,
            "ratio": ratio,
            "hint": hint,
            "decides_verdict": False,
        },
    }

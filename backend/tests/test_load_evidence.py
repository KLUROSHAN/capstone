"""
Tests for the direct load evidence, the repeated loaded passes, the hard limits
and the negative controls.

The unit tests need no network. The integration tests run the real scanner
against real local targets, because the claims being tested are about what
happens under concurrent load and cannot be shown with synthetic observations.
"""
from __future__ import annotations

import asyncio
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.security import Credentials, ScanConfig, Scanner
from app.security import jobs
from app.security.api import router
from app.security.loadcheck import (
    DEMONSTRATED,
    NOT_DEMONSTRATED,
    UNKNOWN,
    assess,
    inflight_samples,
    merge_loaded_passes,
)
from app.security.models import Observation, Phase
from app.security.scan import LoadGenerator, _load_evidence_findings
from targets.negative_controls import make_app

from .conftest import serve


def obs(probe_id="p", status=200, headers=None, phase=Phase.LOADED, body="", error=None):
    return Observation(probe_id=probe_id, phase=phase, status=status, headers=headers or {},
                       body_text=body, elapsed_ms=5.0, content_length=len(body), error=error)


# ---------------------------------------------------------------- assess()
class TestAssess:
    def test_counter_at_target_is_demonstrated(self):
        e = assess(target_inflight=12, samples=[11, 12, 12, 13])
        assert e["verdict"] == DEMONSTRATED and e["basis"] == "direct_counter"
        assert e["direct"]["median"] == 12 and e["direct"]["max"] == 13

    def test_probe_itself_counts_toward_the_level(self):
        assert assess(target_inflight=12, samples=[11, 11, 11])["verdict"] == DEMONSTRATED
        assert assess(target_inflight=12, samples=[10, 10, 10])["verdict"] == NOT_DEMONSTRATED

    def test_low_counter_is_not_demonstrated(self):
        e = assess(target_inflight=12, samples=[0, 0, 1, 0], load_path="/")
        assert e["verdict"] == NOT_DEMONSTRATED and "'/'" in e["reason"]

    def test_no_counter_and_no_change_is_unknown(self):
        e = assess(target_inflight=12, samples=[])
        assert e["verdict"] == UNKNOWN and e["direct"] is None

    def test_recovered_change_demonstrates_load_without_a_counter(self):
        e = assess(target_inflight=12, samples=[], confirmed_findings=2)
        assert e["verdict"] == DEMONSTRATED and e["basis"] == "recovered_change"

    def test_a_low_counter_outranks_a_stray_finding(self):
        e = assess(target_inflight=12, samples=[0, 0, 1], confirmed_findings=1, load_path="/")
        assert e["verdict"] == NOT_DEMONSTRATED and e["basis"] == "direct_counter"
        assert "appeared anyway" in e["reason"]
        (f,) = _load_evidence_findings(e, "/", [], differential_count=1)
        assert f.id == "load_phase_ineffective"

    def test_latency_ratio_never_decides_the_verdict(self):
        # much slower, but nothing in flight: NOT effective
        slow = assess(target_inflight=12, samples=[0, 0, 0], calm_ms=2.0, loaded_ms=14.0)
        assert slow["latency"]["ratio"] == 7.0 and slow["verdict"] == NOT_DEMONSTRATED
        # no slower at all, but the level was reached: effective
        flat = assess(target_inflight=12, samples=[12, 12, 12], calm_ms=2.0, loaded_ms=2.0)
        assert flat["latency"]["ratio"] == 1.0 and flat["verdict"] == DEMONSTRATED
        # no counter: the ratio still does not turn "unknown" into anything else
        for loaded_ms in (2.0, 40.0):
            assert assess(target_inflight=12, samples=[], calm_ms=2.0, loaded_ms=loaded_ms)["verdict"] == UNKNOWN
        assert slow["latency"]["decides_verdict"] is False

    def test_load_cut_short_is_not_demonstrated(self):
        e = assess(target_inflight=4, samples=[4, 4, 4], load_cut_short=True)
        assert e["verdict"] == NOT_DEMONSTRATED and e["basis"] == "load_cut_short"

    def test_inflight_samples_reads_the_header_case_insensitively(self):
        passes = [{"a": obs("a", headers={"X-Inflight": "7"}), "b": obs("b", headers={"x-inflight": "9"})},
                  {"a": obs("a", headers={"X-INFLIGHT": " 3 "}), "b": obs("b", headers={"X-Inflight": "n/a"})}]
        assert sorted(inflight_samples(passes)) == [3, 7, 9]
        assert inflight_samples(passes, header="x-other") == []


# ------------------------------------------------------- inconclusive findings
class TestInconclusiveFindings:
    def test_no_finding_when_load_is_demonstrated_or_something_was_found(self):
        ok = assess(target_inflight=8, samples=[8, 8])
        assert _load_evidence_findings(ok, "/__slow", [], 0) == []
        unknown = assess(target_inflight=8, samples=[])
        assert _load_evidence_findings(unknown, "/", [], differential_count=1) == []

    def test_counter_below_target_is_reported_as_ineffective(self):
        e = assess(target_inflight=8, samples=[0, 1, 0], load_path="/")
        (f,) = _load_evidence_findings(e, "/", ["/api/search"], 0)
        assert f.id == "load_phase_ineffective" and f.severity.value == "info"
        assert "/api/search" in f.description and "inconclusive" in f.description

    def test_no_counter_is_reported_as_unverified_not_clean(self):
        e = assess(target_inflight=8, samples=[], calm_ms=3.0, loaded_ms=30.0)
        (f,) = _load_evidence_findings(e, "/", [], 0)
        assert f.id == "load_phase_unverified" and "inconclusive" in f.description

    def test_both_ids_have_a_written_explanation(self):
        from app.security.knowledge import FALLBACK, explain
        assert explain("load_phase_ineffective") is not FALLBACK
        assert explain("load_phase_unverified") is not FALLBACK


# ------------------------------------------------------------- loaded passes
class TestMergeLoadedPasses:
    def test_anomaly_in_a_later_pass_is_kept(self):
        calm = {"admin": obs("admin", 403, phase=Phase.CALM), "home": obs("home", 200, phase=Phase.CALM)}
        quiet = {"admin": obs("admin", 403), "home": obs("home", 200)}
        hit = {"admin": obs("admin", 200), "home": obs("home", 200)}
        merged, summary = merge_loaded_passes(calm, [quiet, hit, quiet])
        assert merged["admin"].status == 200            # the fail-open observation survives
        assert summary["found_only_in_later_pass"] == {"admin": 2}
        assert summary["probes_with_anomaly"] == 1

    def test_single_quiet_pass_reports_nothing(self):
        calm = {"admin": obs("admin", 403, phase=Phase.CALM)}
        merged, summary = merge_loaded_passes(calm, [{"admin": obs("admin", 403)}])
        assert merged["admin"].status == 403
        assert summary == {"probes_with_anomaly": 0, "found_only_in_later_pass": {}}

    def test_anomaly_in_first_pass_is_not_counted_as_late(self):
        calm = {"admin": obs("admin", 403, phase=Phase.CALM)}
        merged, summary = merge_loaded_passes(calm, [{"admin": obs("admin", 200)}, {"admin": obs("admin", 403)}])
        assert merged["admin"].status == 200 and summary["found_only_in_later_pass"] == {}


# --------------------------------------------------------------- load limits
class TestLoadGeneratorLimits:
    def _run(self, **kwargs):
        with serve(make_app("variation")) as url:
            async def go():
                gen = LoadGenerator(url, "/__slow?ms=20", 4, warmup_seconds=0.0, **kwargs)
                await gen.start()
                await asyncio.sleep(0.8)
                still_running = gen.running
                await gen.stop()
                await gen.stop()                         # idempotent
                return still_running, gen.stats()
            return asyncio.run(go())

    def test_request_cap_stops_the_generator(self):
        running, stats = self._run(max_requests=10)
        assert not running and stats["stopped_by"] == "request_cap" and stats["requests_sent"] <= 10

    def test_time_cap_stops_the_generator(self):
        running, stats = self._run(max_seconds=0.2)
        assert not running and stats["stopped_by"] == "time_cap"

    def test_stop_request_stops_the_generator(self):
        flag = {"stop": False}
        with serve(make_app("variation")) as url:
            async def go():
                gen = LoadGenerator(url, "/__slow?ms=20", 4, warmup_seconds=0.0, should_stop=lambda: flag["stop"])
                await gen.start()
                await asyncio.sleep(0.2)
                flag["stop"] = True
                await asyncio.sleep(0.3)
                running = gen.running
                await gen.stop()
                return running, gen.stats()
            running, stats = asyncio.run(go())
        assert not running and stats["stopped_by"] == "stop_requested"
        assert stats["peak_inflight"] <= 4 and stats["requests_sent"] > 0


# ------------------------------------------------- real scans, real targets
FAST = dict(load_warmup_seconds=0.5, recovery_settle_seconds=0.5, verify_tls=False)


def scan(url, **kwargs):
    config = ScanConfig(url=url, authorized=True, include_auth=True,
                        credentials=Credentials(low_priv_token="customer-token"),
                        **{**FAST, **kwargs})
    return asyncio.run(Scanner(config).run()).to_dict()


def differential(result, confirmed=None):
    out = [f for f in result["findings"] if f["check_type"] == "differential" and f["severity"] != "info"]
    if confirmed is not None:
        out = [f for f in out if f["confirmed_by_recovery"] is confirmed]
    return sorted({f["id"].split("::")[0] for f in out})


class TestNegativeControls:
    def test_flat_latency_flaw_is_found_and_load_is_judged_by_the_counter(self):
        with serve(make_app("flat")) as url:
            r = scan(url, load_concurrency=16, load_path="/__slow?ms=250")
        assert r["status"] == "completed"
        assert "authz_fail_open_load" in differential(r, confirmed=True)
        e = r["load_evidence"]
        assert e["verdict"] == DEMONSTRATED and e["basis"] == "direct_counter"
        assert e["direct"]["median"] >= 15 and r["stress_effective"] is True
        assert r["loaded_passes"] == 3

    def test_latched_change_is_flagged_for_review_never_confirmed(self):
        with serve(make_app("latched")) as url:
            r = scan(url, load_concurrency=16, load_path="/__slow?ms=250")
        assert differential(r, confirmed=True) == []
        assert {"authz_fail_open_load", "headers_dropped_load"} <= set(differential(r, confirmed=False))

    def test_harmless_variation_produces_no_differential_finding(self):
        with serve(make_app("variation")) as url:
            r = scan(url, load_concurrency=16, load_path="/__slow?ms=250")
        assert differential(r) == []
        assert r["load_evidence"]["verdict"] == DEMONSTRATED       # clean AND shown to be under load
        assert not [f for f in r["findings"] if f["id"].startswith("load_phase")]

    def test_slow_under_load_produces_no_differential_finding(self):
        with serve(make_app("slow")) as url:
            r = scan(url, load_concurrency=16, load_path="/__slow?ms=250")
        assert differential(r) == []
        assert r["stress_ratio"] > 1.5                               # much slower...
        assert r["load_evidence"]["basis"] == "direct_counter"       # ...but that is not what decides

    def test_load_on_a_fast_path_is_inconclusive_whatever_the_latency_says(self):
        with serve(make_app("flat")) as url:
            r = scan(url, load_concurrency=12, load_path="/")
        # A stray finding is possible here: twelve connections on a fast path can
        # touch the threshold for an instant. What must hold either way is that
        # the counter decides, and that the run is reported as inconclusive.
        assert r["load_evidence"]["verdict"] == NOT_DEMONSTRATED and r["stress_effective"] is False
        assert r["load_evidence"]["direct"]["median"] < 8
        assert [f["id"] for f in r["findings"] if f["id"].startswith("load_phase")] == ["load_phase_ineffective"]

    def test_single_pass_mode_still_works(self):
        with serve(make_app("flat")) as url:
            r = scan(url, load_concurrency=16, load_path="/__slow?ms=250", loaded_passes=1)
        assert r["loaded_passes"] == 1 and r["load_evidence"]["found_only_in_later_pass"] == {}


class TestScanLimits:
    def test_watchdog_ends_a_scan_and_removes_the_load(self):
        with serve(make_app("variation")) as url:
            started = time.time()
            r = scan(url, load_concurrency=4, load_path="/__slow?ms=250",
                     recovery_settle_seconds=30.0, max_scan_seconds=2.0)
            assert r["status"] == "failed" and "maximum runtime" in r["error"]
            assert time.time() - started < 6
            time.sleep(0.6)
            import httpx
            assert httpx.get(url + "/__truth", trust_env=False).json()["inflight"] == 0

    def test_stop_request_ends_a_scan(self):
        flag = {"stop": False}
        with serve(make_app("variation")) as url:
            config = ScanConfig(url=url, authorized=True, load_concurrency=4, load_path="/__slow?ms=250",
                                **{**FAST, "recovery_settle_seconds": 30.0})

            async def go():
                task = asyncio.create_task(Scanner(config, should_stop=lambda: flag["stop"]).run())
                await asyncio.sleep(1.5)
                flag["stop"] = True
                return await asyncio.wait_for(task, 10)
            result = asyncio.run(go())
        assert result.status == "failed" and "stopped on request" in result.error

    def test_unauthorized_scan_still_sends_nothing(self):
        with serve(make_app("variation")) as url:
            result = asyncio.run(Scanner(ScanConfig(url=url, authorized=False)).run())
            import httpx
            assert result.status == "failed" and "Authorization required" in result.error
            assert httpx.get(url + "/__truth", trust_env=False).json()["peak_inflight"] == 0


# ------------------------------------------------------------------- API
@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _wait(client, scan_id, seconds=20):
    deadline = time.time() + seconds
    snap = {}
    while time.time() < deadline:
        snap = client.get(f"/api/scan/{scan_id}").json()
        if snap["status"] in ("completed", "failed"):
            break
        time.sleep(0.1)
    return snap


class TestApi:
    def test_scan_reports_load_evidence(self, client):
        with serve(make_app("flat")) as url:
            scan_id = client.post("/api/scan", json={
                "url": url, "authorized": True, "low_priv_token": "customer-token",
                "load_concurrency": 16, "load_path": "/__slow?ms=250", "loaded_passes": 2}).json()["scan_id"]
            snap = _wait(client, scan_id)
        assert snap["status"] == "completed" and snap["loaded_passes"] == 2
        assert snap["load_evidence"]["verdict"] == DEMONSTRATED
        assert client.get(f"/api/scan/{scan_id}/report.pdf").content.startswith(b"%PDF-")

    def test_running_scan_can_be_stopped(self, client):
        with serve(make_app("variation")) as url:
            scan_id = client.post("/api/scan", json={
                "url": url, "authorized": True, "load_concurrency": 4, "load_path": "/__slow?ms=250"}).json()["scan_id"]
            time.sleep(0.5)
            assert client.post(f"/api/scan/{scan_id}/stop").json()["status"] == "stopping"
            snap = _wait(client, scan_id, 10)
        assert snap["status"] == "failed" and "stopped on request" in snap["error"]
        assert client.post(f"/api/scan/{scan_id}/stop").status_code == 409       # no longer running
        assert client.post("/api/scan/doesnotexist/stop").status_code == 404

    def test_too_many_simultaneous_scans_are_refused(self, client, monkeypatch):
        monkeypatch.setattr(jobs, "MAX_CONCURRENT_SCANS", 1)
        with serve(make_app("variation")) as url:
            body = {"url": url, "authorized": True, "load_concurrency": 2, "load_path": "/__slow?ms=250"}
            first = client.post("/api/scan", json=body)
            second = client.post("/api/scan", json=body)
            assert first.status_code == 200
            assert second.status_code == 429 and "already running" in second.json()["detail"]

    @pytest.mark.parametrize("field,value", [("loaded_passes", 0), ("loaded_passes", 11), ("target_inflight", 0)])
    def test_new_fields_are_validated(self, client, field, value):
        r = client.post("/api/scan", json={"url": "http://127.0.0.1:59999", "authorized": True, field: value})
        assert r.status_code == 422

    def test_finished_scans_are_pruned(self, monkeypatch):
        monkeypatch.setattr(jobs, "MAX_KEPT_SCANS", 3)
        manager = jobs.ScanManager()
        ids = []
        for _ in range(5):
            job = manager.create(ScanConfig(url="http://127.0.0.1:59999", authorized=False))
            job._thread.join(5)
            ids.append(job.id)
        kept = {j["id"] for j in manager.list_jobs()}
        assert len(kept) <= 3 and ids[-1] in kept and ids[0] not in kept

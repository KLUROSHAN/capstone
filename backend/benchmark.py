"""
Repeatable evaluation of Engine 2 against the bundled targets.

run_scan.py shows one scan. This runs each configuration several times, scores
every run against the target's published ground truth, and reports rates with
95% Wilson intervals, so the claims in the write-up rest on counts rather than
on one good run.

    python3 benchmark.py                 # 10 repeats per configuration
    python3 benchmark.py --repeats 20 --out benchmark_results/my-run

It starts every target itself on a free loopback port and stops it afterwards.
Nothing outside 127.0.0.1 is contacted. Output:

    <out>/runs.json       one record per scan (the raw data)
    <out>/BENCHMARK.md    the tables, generated from runs.json

What it measures:

  default        the vulnerable target at the default settings
  near-threshold load concurrency at and just under the target's threshold,
                 with 1 loaded pass (the original behaviour) and with 3
  fast-path      load aimed at the cheap home page: what the direct evidence
                 says versus what the old latency-ratio rule would have said
  controls       the four negative controls and the two correctly built apps
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import platform
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx

from app.security import Credentials, ScanConfig, Scanner
from run_scan import TRUTH_MAP

HERE = Path(__file__).resolve().parent
OLD_RATIO_RULE = 1.5


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (0.0 if k == 0 else max(0.0, centre - half), 1.0 if k == n else min(1.0, centre + half))


def rate(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({lo * 100:.0f}-{hi * 100:.0f}%)"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Target:
    """One bundled target running as its own process on a free loopback port."""

    def __init__(self, module: str, env: dict[str, str] | None = None):
        self.module, self.env = module, env or {}
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None

    def __enter__(self) -> "Target":
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", f"targets.{self.module}:app", "--host", "127.0.0.1",
             "--port", str(self.port), "--log-level", "error"],
            cwd=HERE, env={**os.environ, **self.env}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                httpx.get(self.url + "/", timeout=1, trust_env=False)
                return self
            except httpx.HTTPError:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"target {self.module} exited early")
                time.sleep(0.1)
        self.__exit__()
        raise RuntimeError(f"target {self.module} did not start")

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def truth(self) -> dict:
        try:
            r = httpx.get(self.url + "/__truth", timeout=3, trust_env=False)
            data = r.json() if r.status_code == 200 else {}
            return data if isinstance(data, dict) else {}
        except (httpx.HTTPError, ValueError):
            return {}

    def reset(self) -> None:
        try:
            httpx.post(self.url + "/__reset", timeout=3, trust_env=False)
        except httpx.HTTPError:
            pass


def build_configs() -> list[dict]:
    slow = "/__slow?ms=250"
    configs = [
        {"name": "default", "group": "default", "module": "vulnerable_app", "env": {},
         "scan": {"load_concurrency": 24, "load_path": slow}},
    ]
    for concurrency in (6, 8):
        for passes in (1, 3):
            configs.append({"name": f"near-threshold c={concurrency}, {passes} pass{'es' if passes > 1 else ''}",
                            "group": "near-threshold", "module": "vulnerable_app", "env": {"VULN_LOAD_THRESHOLD": "8"},
                            "scan": {"load_concurrency": concurrency, "load_path": slow, "loaded_passes": passes}})
    configs.append({"name": "fast-path (load on /)", "group": "fast-path", "module": "vulnerable_app", "env": {},
                    "scan": {"load_concurrency": 12, "load_path": "/"}})
    for mode in ("latched", "variation", "slow", "flat"):
        configs.append({"name": f"control: {mode}", "group": "controls", "module": "negative_controls",
                        "env": {"NEG_MODE": mode}, "scan": {"load_concurrency": 16, "load_path": slow}})
    for module in ("spa_catchall", "split_routing"):
        configs.append({"name": f"correct app: {module}", "group": "controls", "module": module, "env": {},
                        "scan": {"load_concurrency": 16, "load_path": "/"}})
    return configs


def score(result: dict, truth: dict) -> dict:
    findings = result["findings"]
    real = [f for f in findings if f["severity"] != "info"]
    differential = [f for f in real if f["check_type"] == "differential"]
    record = {
        "status": result["status"],
        "error": result["error"],
        "duration_s": result["duration_s"],
        "non_info_findings": len(real),
        "differential_confirmed": sorted({f["id"].split("::")[0] for f in differential if f["confirmed_by_recovery"]}),
        "differential_for_review": sorted({f["id"].split("::")[0] for f in differential
                                           if f["confirmed_by_recovery"] is False}),
        "differential_any": sorted({f["id"].split("::")[0] for f in differential}),
        "inconclusive_notice": sorted(f["id"] for f in findings if f["id"].startswith("load_phase")),
        "stress_ratio": result.get("stress_ratio"),
        "old_rule_says_effective": (result.get("stress_ratio") or 0) >= OLD_RATIO_RULE,
    }
    evidence = result.get("load_evidence") or {}
    record["verdict"] = evidence.get("verdict")
    record["basis"] = evidence.get("basis")
    record["inflight_median"] = (evidence.get("direct") or {}).get("median")
    record["found_only_in_later_pass"] = sorted(evidence.get("found_only_in_later_pass") or {})
    ground = truth.get("ground_truth")
    if ground:
        detected = {TRUTH_MAP.get(f["id"].split("::")[0]) for f in findings} - {None}
        for cls in ("static", "load"):
            planted = [k for k, v in ground.items() if v["class"] == cls]
            record[f"{cls}_planted"] = len(planted)
            record[f"{cls}_detected"] = sorted(k for k in planted if k in detected)
            record[f"{cls}_missed"] = sorted(k for k in planted if k not in detected)
    return record


def run_config(cfg: dict, repeats: int) -> list[dict]:
    records = []
    with Target(cfg["module"], cfg["env"]) as target:
        for i in range(repeats):
            target.reset()
            truth = target.truth()
            config = ScanConfig(
                url=target.url, authorized=True, include_auth=True, verify_tls=False,
                credentials=Credentials(low_priv_token="customer-token", admin_token="admin-token"),
                audit_endpoint="/__truth" if truth else None, **cfg["scan"])
            result = asyncio.run(Scanner(config).run()).to_dict()
            records.append({"config": cfg["name"], "group": cfg["group"], "repeat": i,
                            "scan_settings": cfg["scan"], "target_env": cfg["env"], **score(result, truth)})
    return records


def render(records: list[dict], meta: dict) -> str:
    by_cfg: dict[str, list[dict]] = {}
    for r in records:
        by_cfg.setdefault(r["config"], []).append(r)
    out = [
        "# Engine 2 benchmark",
        "",
        f"Generated by `benchmark.py` from `runs.json`. {meta['repeats']} repeats per configuration, "
        f"{len(records)} scans, {meta['wall_s']} s. Python {meta['python']} on {meta['platform']}, "
        f"{meta['cpus']} logical cores. Intervals are 95% Wilson intervals.",
        "",
        "Detection on planted targets says nothing about how common these flaws are in real systems.",
        "",
        "## Detection on the vulnerable target",
        "",
        "Cells count flaw-runs: planted flaws x repeats.",
        "",
        "| Configuration | Static flaws detected | Load flaws detected | Runs with every load flaw | Probes that changed only in a later pass (mean per run) | In-flight median | Latency ratio, median |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, rs in by_cfg.items():
        if "load_planted" not in rs[0]:
            continue
        sk, sn = sum(len(r["static_detected"]) for r in rs), sum(r["static_planted"] for r in rs)
        lk, ln = sum(len(r["load_detected"]) for r in rs), sum(r["load_planted"] for r in rs)
        full = sum(not r["load_missed"] for r in rs)
        late = statistics.mean(len(r["found_only_in_later_pass"]) for r in rs)
        inflight = [r["inflight_median"] for r in rs if r["inflight_median"] is not None]
        ratios = [r["stress_ratio"] for r in rs if r["stress_ratio"] is not None]
        out.append(f"| {name} | {rate(sk, sn)} | {rate(lk, ln)} | {rate(full, len(rs))} | {late:.1f} "
                   f"| {f'{statistics.median(inflight):g}' if inflight else '-'} "
                   f"| {f'{statistics.median(ratios):.2f}' if ratios else '-'} |")
    out += [
        "",
        "## Load evidence versus the old latency-ratio rule",
        "",
        f"The old rule called the load phase effective when the latency ratio was at least {OLD_RATIO_RULE}.",
        "",
        "| Configuration | Verdict from direct evidence | Old rule would say 'effective' | Runs with a confirmed load finding | Runs reported inconclusive |",
        "|---|---|---|---|---|",
    ]
    for name, rs in by_cfg.items():
        verdicts: dict[str, int] = {}
        for r in rs:
            key = f"{r['verdict']} ({r['basis']})"
            verdicts[key] = verdicts.get(key, 0) + 1
        out.append(f"| {name} | {', '.join(f'{k} x{v}' for k, v in sorted(verdicts.items()))} "
                   f"| {rate(sum(r['old_rule_says_effective'] for r in rs), len(rs))} "
                   f"| {rate(sum(bool(r['differential_confirmed']) for r in rs), len(rs))} "
                   f"| {rate(sum(bool(r['inconclusive_notice']) for r in rs), len(rs))} |")
    out += [
        "",
        "## Negative controls and correctly built apps",
        "",
        "| Target | Runs with a differential finding confirmed by recovery | Runs with a differential finding flagged for review | Findings confirmed (union) | Findings for review (union) |",
        "|---|---|---|---|---|",
    ]
    for name, rs in by_cfg.items():
        if rs[0]["group"] != "controls":
            continue
        confirmed = sorted({x for r in rs for x in r["differential_confirmed"]})
        review = sorted({x for r in rs for x in r["differential_for_review"]})
        out.append(f"| {name} | {rate(sum(bool(r['differential_confirmed']) for r in rs), len(rs))} "
                   f"| {rate(sum(bool(r['differential_for_review']) for r in rs), len(rs))} "
                   f"| {', '.join(confirmed) or 'none'} | {', '.join(review) or 'none'} |")
    out += [
        "",
        "Expected: `latched` only flagged for review, never confirmed; `variation`, `slow` and both correct apps "
        "no differential finding at all; `flat` the authorisation fail-open confirmed.",
        "",
        "## Runs that did not complete",
        "",
    ]
    failed = [r for r in records if r["status"] != "completed"]
    out.append("None." if not failed else "\n".join(f"- {r['config']} repeat {r['repeat']}: {r['error']}" for r in failed))
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repeats", type=int, default=10)
    parser.add_argument("--out", default=None)
    parser.add_argument("--render", metavar="DIR", default=None,
                        help="do not scan; rebuild BENCHMARK.md from DIR/runs.json and DIR/meta.json")
    args = parser.parse_args()
    if args.render:
        folder = Path(args.render)
        records = json.loads((folder / "runs.json").read_text())
        meta = json.loads((folder / "meta.json").read_text())
        (folder / "BENCHMARK.md").write_text(render(records, meta))
        print(f"rebuilt {folder / 'BENCHMARK.md'}")
        return 0
    out = Path(args.out) if args.out else HERE / "benchmark_results" / time.strftime("%Y%m%dT%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    records: list[dict] = []
    configs = build_configs()
    for n, cfg in enumerate(configs, 1):
        t0 = time.time()
        records += run_config(cfg, args.repeats)
        print(f"[{n}/{len(configs)}] {cfg['name']}: {args.repeats} runs in {time.time() - t0:.0f} s", flush=True)
        (out / "runs.json").write_text(json.dumps(records, indent=1))
    meta = {"repeats": args.repeats, "wall_s": round(time.time() - started), "python": platform.python_version(),
            "platform": platform.platform(), "cpus": os.cpu_count()}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    (out / "BENCHMARK.md").write_text(render(records, meta))
    print(f"wrote {out / 'runs.json'} and {out / 'BENCHMARK.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

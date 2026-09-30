"""
End-to-end demonstration and evaluation run.

Scans the deliberately vulnerable target through all five phases, prints the
findings, and scores them against the target's published ground truth so the
detection rate is measured rather than asserted.

    python3 targets/vulnerable_app.py &      # terminal 1
    python3 run_scan.py                      # terminal 2
"""
from __future__ import annotations

import asyncio
import sys

import httpx

from app.security import Credentials, ScanConfig, Scanner

TARGET = "http://127.0.0.1:9000"

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH    ",
    "medium": "MEDIUM  ",
    "low": "LOW     ",
    "info": "INFO    ",
}

# Maps a finding id to the ground-truth id it satisfies. Differential findings
# carry a ::probe suffix, so matching is done on the prefix.
TRUTH_MAP = {
    "missing_csp": "missing_csp",
    "missing_hsts": "missing_hsts",
    "missing_xcto": "missing_xcto",
    "missing_xfo": "missing_xfo",
    "version_disclosure": "version_disclosure",
    "insecure_cookie": "insecure_cookie",
    "permissive_cors": "permissive_cors",
    "directory_listing": "directory_listing",
    "dangerous_methods": "dangerous_methods",
    "verbose_errors": "verbose_errors",
    "source_map_exposed": "source_map_exposed",
    "secret_in_bundle": "secrets_in_bundle",
    "api_orders_noauth": "unauth_api_access",
    "api_admin_noauth": "client_side_only_authz",
    "client_side_only_authz": "client_side_only_authz",
    "debug_config": "unauth_api_access",
    "endpoints_in_bundle": "endpoints_in_bundle",
    "audit_log_drop_load": "audit_log_drop_load",
    "headers_dropped_load": "headers_dropped_load",
    "authz_fail_open_load": "authz_fail_open_load",
    "stack_trace_leak_load": "stack_trace_leak_load",
    "headers_dropped_load": "headers_dropped_load",
    "rate_limit_bypass_load": "rate_limit_bypass_load",
}


def hr(title: str) -> None:
    print("\n" + "=" * 78)
    print("  " + title)
    print("=" * 78)


def truth_id_for(finding_id: str) -> str | None:
    base = finding_id.split("::")[0]
    return TRUTH_MAP.get(base)


async def main() -> int:
    # Confirm the target is up before doing anything else.
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            truth = (await c.get(f"{TARGET}/__truth")).json()
            await c.post(f"{TARGET}/__reset")
    except Exception as exc:  # noqa: BLE001
        print(f"Cannot reach the target at {TARGET}: {exc}")
        print("Start it first:  python3 targets/vulnerable_app.py")
        return 1

    ground_truth = truth["ground_truth"]
    n_static = sum(1 for v in ground_truth.values() if v["class"] == "static")
    n_load = sum(1 for v in ground_truth.values() if v["class"] == "load")

    hr("TARGET")
    print(f"  URL              {TARGET}")
    print(f"  Planted flaws    {len(ground_truth)}  ({n_static} static, {n_load} load-induced)")
    print(f"  Load threshold   {truth['load_threshold']} concurrent requests")

    config = ScanConfig(
        url=TARGET,
        authorized=True,                 # this is our own local target
        include_auth=True,
        credentials=Credentials(low_priv_token="customer-token", admin_token="admin-token"),
        load_concurrency=24,
        verify_tls=False,
        audit_endpoint="/__truth",
    )

    phase_names = {
        "discover": "1/5  Reading the target's JavaScript to map its API",
        "baseline": "2/5  Probing the idle target (baseline)",
        "stress": "3/5  Driving the target to its breaking point",
        "probe_loaded": "4/5  Probing the same suite while it is struggling",
        "recover": "5/5  Removing load and re-probing to confirm causation",
        "analyse": "     Comparing phases",
    }

    hr("SCAN")
    scanner = Scanner(config, on_phase=lambda p: print("  " + phase_names.get(p, p)))
    result = await scanner.run()

    if result.status != "completed":
        print(f"\n  Scan failed: {result.error}")
        return 1

    d = result.to_dict()

    hr("DISCOVERY")
    print(f"  Endpoints found in the bundle : {len(d['discovered_endpoints'])}")
    for e in d["discovered_endpoints"]:
        print(f"      {e}")
    print(f"  Credentials found in the bundle: {len(d['secrets_found'])}")
    for s in d["secrets_found"]:
        print(f"      {s['label']:<28} {s['value']}")

    hr(f"FINDINGS  ({d['summary']['total']} total)")
    for sev in SEV_ORDER:
        group = [f for f in d["findings"] if f["severity"] == sev]
        if not group:
            continue
        for f in group:
            tag = "DIFFERENTIAL" if f["check_type"] == "differential" else "static"
            print(f"\n  [{SEV_LABEL[sev]}] {f['title']}   ({tag})")
            print(f"     OWASP    {f['owasp']}")
            print(f"     Evidence {f['evidence'][:150].splitlines()[0] if f['evidence'] else '-'}")
            if f["check_type"] == "differential":
                c, l = f.get("calm"), f.get("loaded")
                # Most differential findings carry an observation summary on each
                # side. The audit-log check compares counters instead, so the
                # shape differs and has to be handled rather than assumed.
                if c and l and "status" in c and "status" in l:
                    print(f"     Calm     HTTP {c['status']}  {c['elapsed_ms']} ms")
                    print(f"     Loaded   HTTP {l['status']}  {l['elapsed_ms']} ms")
                elif c and l:
                    print(f"     Calm     {c}")
                    print(f"     Loaded   {l}")
                conf = f.get("confirmed_by_recovery")
                if conf is None:
                    note = "not applicable to this check"
                elif conf:
                    note = "behaviour returned to baseline - load confirmed as cause"
                else:
                    note = "did not return to baseline - flagged for review"
                print(f"     Recovery {note}")

    # ---------------------------------------------------------------- scoring
    detected: set[str] = set()
    unmapped: list[str] = []
    for f in d["findings"]:
        tid = truth_id_for(f["id"])
        if tid:
            detected.add(tid)
        else:
            unmapped.append(f["id"])

    missed = [k for k in ground_truth if k not in detected]

    hr("EVALUATION AGAINST GROUND TRUTH")
    static_truth = [k for k, v in ground_truth.items() if v["class"] == "static"]
    load_truth = [k for k, v in ground_truth.items() if v["class"] == "load"]
    static_hit = [k for k in static_truth if k in detected]
    load_hit = [k for k in load_truth if k in detected]

    print(f"\n  Static flaws         {len(static_hit)}/{len(static_truth)} detected"
          f"   ({100*len(static_hit)//max(1,len(static_truth))}%)")
    print(f"  Load-induced flaws   {len(load_hit)}/{len(load_truth)} detected"
          f"   ({100*len(load_hit)//max(1,len(load_truth))}%)")
    print(f"  Overall              {len(detected)}/{len(ground_truth)} detected"
          f"   ({100*len(detected)//max(1,len(ground_truth))}%)")

    if missed:
        print("\n  Not detected:")
        for k in missed:
            print(f"      {k:<26} {ground_truth[k]['description']}")

    print("\n  Findings not mapped to a planted flaw (context, not false positives):")
    for u in unmapped[:8] or ["      none"]:
        print(f"      {u}")

    hr("WHY THIS MATTERS")
    print("  Every flaw in the load-induced group is invisible to a scanner that")
    print("  tests an idle target. They were found only because the same probe")
    print("  suite ran while the application was at its breaking point, and the")
    print("  two responses were compared.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

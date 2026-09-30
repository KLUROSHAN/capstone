"""
Command-line scanner - point Engine 2 at a target you are authorised to test.

    # safe: sends a handful of ordinary requests, generates no load
    python3 scan_url.py https://your-app.example

    # authenticated: unlocks the checks that need a session
    python3 scan_url.py https://your-app.example --low-priv-token "<token>"

    # full differential: GENERATES LOAD - read the warning below first
    python3 scan_url.py https://your-app.example --with-load --concurrency 6

STATIC MODE IS THE DEFAULT, ON PURPOSE.

Generating load against a live system is a deliberate act. A small instance can
be taken offline by it, and a hosting provider may treat sustained load as
abuse. --with-load has to be asked for explicitly, and it warns before it runs.

Only ever point this at a system you own or have written permission to test.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from urllib.parse import urlparse

from app.security import Credentials, ScanConfig, Scanner

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
COLOURS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[37m",
}
RESET = "\033[0m"


def hr(title: str) -> None:
    print("\n" + "=" * 78)
    print("  " + title)
    print("=" * 78)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Differential security scanner (Engine 2)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("url", help="target base URL - one you are authorised to test")
    p.add_argument("--with-load", action="store_true",
                   help="run the full differential scan. GENERATES LOAD against the target.")
    p.add_argument("--concurrency", type=int, default=6,
                   help="concurrent requests during the load phase (default 6; keep this low "
                        "for small instances)")
    p.add_argument("--load-path", default="/",
                   help="path to load during the stressed phase (default /)")
    p.add_argument("--admin-token", default=None)
    p.add_argument("--low-priv-token", default=None,
                   help="a NON-admin token; unlocks the authorisation checks")
    p.add_argument("--peer-token", default=None,
                   help="a SECOND ordinary account; unlocks cross-user data checks "
                        "(two customers are more useful than admin+customer)")
    p.add_argument("--audit-endpoint", default=None,
                   help="JSON log-introspection endpoint; enables the A09 logging check")
    p.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    p.add_argument("--json", dest="as_json", action="store_true", help="emit JSON instead of text")
    p.add_argument("--yes", action="store_true", help="skip the load-phase confirmation prompt")
    return p.parse_args()


def confirm_load(url: str, concurrency: int) -> bool:
    host = urlparse(url).netloc
    print()
    print("  " + "!" * 74)
    print(f"  You have asked to generate load against {host}")
    print()
    print(f"  {concurrency} concurrent requests will be sent for several seconds.")
    print("  This can slow or take down a small instance, and some hosting")
    print("  providers treat sustained load as abuse of their terms.")
    print()
    print("  Only continue if you own this system or have written permission,")
    print("  and you accept that it may become unavailable during the scan.")
    print("  " + "!" * 74)
    print()
    try:
        return input("  Type the hostname to continue: ").strip() == host
    except (EOFError, KeyboardInterrupt):
        return False


async def main() -> int:
    args = parse_args()

    url = args.url.strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if args.with_load and not args.yes:
        if not confirm_load(url, args.concurrency):
            print("  Cancelled. Run without --with-load for the safe static scan.")
            return 1

    creds = Credentials(
        admin_token=args.admin_token,
        low_priv_token=args.low_priv_token,
        peer_token=args.peer_token,
    )
    config = ScanConfig(
        url=url,
        authorized=True,          # the operator asserted this by running the command
        include_auth=creds.available,
        credentials=creds,
        skip_load=not args.with_load,
        load_concurrency=args.concurrency,
        load_path=args.load_path,
        audit_endpoint=args.audit_endpoint,
        verify_tls=not args.insecure,
    )

    labels = {
        "discover": "reading the client JavaScript to map the API",
        "baseline": "probing the target",
        "stress": "generating load",
        "probe_loaded": "re-probing under load",
        "recover": "removing load and re-probing",
        "analyse": "comparing",
    }

    if not args.as_json:
        hr("SCAN")
        print(f"  Target  {url}")
        print(f"  Mode    {'differential (with load)' if args.with_load else 'static (no load generated)'}")
        who = []
        if creds.admin_token: who.append("admin")
        if creds.low_priv_token: who.append("customer")
        if creds.peer_token: who.append("second customer")
        print(f"  Auth    {', '.join(who) if who else 'anonymous'}")
        if len(who) >= 2:
            print("  Compare identity comparison enabled - same request, different people")
        print()

    scanner = Scanner(
        config,
        on_phase=lambda p: None if args.as_json else print(f"  ... {labels.get(p, p)}"),
    )
    result = await scanner.run()
    d = result.to_dict()

    if args.as_json:
        print(json.dumps(d, indent=2))
        return 0 if result.status == "completed" else 1

    if result.status != "completed":
        print(f"\n  Scan failed: {result.error}")
        return 1

    # ---------------------------------------------------------------- output
    hr("DISCOVERY")
    print(f"  Probes sent        {d['probe_count']}")
    print(f"  Endpoints found    {len(d['discovered_endpoints'])}")
    for e in d["discovered_endpoints"][:15]:
        print(f"      {e}")
    if d["secrets_found"]:
        print(f"  Credentials in the client bundle: {len(d['secrets_found'])}")
        for s in d["secrets_found"]:
            print(f"      {s['label']:<32} {s['value']}")

    summary = d["summary"]
    hr(f"FINDINGS  ({summary['total']})")
    if not d["findings"]:
        print("\n  No findings. Every check that ran came back clean.")
    for sev in SEV_ORDER:
        group = [f for f in d["findings"] if f["severity"] == sev]
        for f in group:
            tag = "DIFFERENTIAL" if f["check_type"] == "differential" else "static"
            print(f"\n  {COLOURS[sev]}[{sev.upper():<8}]{RESET} {f['title']}   ({tag})")
            print(f"     OWASP     {f['owasp']}")
            ev = (f["evidence"] or "-").splitlines()[0][:170]
            print(f"     Evidence  {ev}")
            if f.get("occurrences", 1) > 1:
                print(f"     Affects   {f['occurrences']} endpoints")
            if f["check_type"] == "differential":
                c, l = f.get("calm"), f.get("loaded")
                if c and l and "status" in c:
                    print(f"     Calm      HTTP {c['status']}  {c['elapsed_ms']} ms")
                    print(f"     Loaded    HTTP {l['status']}  {l['elapsed_ms']} ms")

    hr("SUMMARY")
    for sev in SEV_ORDER:
        n = summary["by_severity"].get(sev, 0)
        if n:
            print(f"  {sev:<10} {n}")
    print(f"\n  static checks        {summary['static']}")
    print(f"  differential checks  {summary['differential']}")
    print(f"  duration             {d['duration_s']}s")

    if not args.with_load:
        print("\n  Static mode: 15 of the 23 checks ran. The eight load-induced")
        print("  checks need --with-load, which generates traffic against the target.")
    if not creds.available:
        print("\n  Unauthenticated: the six checks needing a session were skipped.")
        print("  Supply --low-priv-token to run them.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

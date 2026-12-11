#!/usr/bin/env python3
"""Automated OSINT Tool: CLI entry point.

Examples:
    python main.py example.com
    python main.py 8.8.8.8
    python main.py someone@example.com
    python main.py johndoe --type username
    python main.py example.com --modules domain,web --format json,html
"""
import argparse
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import config
from modules import MODULES, TARGET_MODULES
from reporter import save_reports
from utils import detect_target_type, safe_run

BANNER = r"""
   ___  ____ ___ _   _ _____   _____           _
  / _ \/ ___|_ _| \ | |_   _| |_   _|__   ___ | |
 | | | \___ \| ||  \| | | |     | |/ _ \ / _ \| |
 | |_| |___) | || |\  | | |     | | (_) | (_) | |
  \___/|____/___|_| \_| |_|     |_|\___/ \___/|_|
 Use only on targets you own or are authorised to test.
"""

log = logging.getLogger("osint")


def parse_args():
    p = argparse.ArgumentParser(description="Automated OSINT tool (public data only)")
    p.add_argument("target", help="domain, IP, email address or username")
    p.add_argument(
        "-t", "--type", choices=["auto", "domain", "ip", "email", "username"], default="auto",
        help="target type (default: auto-detect)",
    )
    p.add_argument(
        "-m", "--modules",
        help=f"comma-separated modules to run ({', '.join(MODULES)}); default depends on target type",
    )
    p.add_argument("-o", "--output", default=config.DEFAULT_OUTPUT_DIR, help="output directory")
    p.add_argument("-f", "--format", default="json,html", help="report formats: json,html")
    p.add_argument("--workers", type=int, default=config.MAX_WORKERS, help="parallel modules")
    p.add_argument("-q", "--quiet", action="store_true", help="no banner / progress output")
    return p.parse_args()


def run_module(name: str, target: str):
    start = time.perf_counter()
    data = safe_run(MODULES[name].run, target)
    return name, data, round(time.perf_counter() - start, 2)


def summarize(results: dict) -> list:
    """A few headline findings for the console."""
    lines = []
    d = results.get("domain", {})
    if isinstance(d.get("subdomains"), list):
        lines.append(f"Subdomains found: {len(d['subdomains'])}")
    sec = d.get("email_security", {})
    if isinstance(sec, dict) and "has_spf" in sec:
        lines.append(f"SPF: {'yes' if sec['has_spf'] else 'NO'} | DMARC: {'yes' if sec['has_dmarc'] else 'NO'}")
    w = results.get("web", {}).get("http", {})
    if isinstance(w, dict) and w.get("security_headers_missing"):
        lines.append(f"Missing security headers: {len(w['security_headers_missing'])}")
    i = results.get("ip", {})
    ports = (i.get("internetdb") or {}).get("ports") if isinstance(i, dict) else None
    if ports:
        lines.append(f"Open ports (InternetDB): {ports}")
    u = results.get("username", {})
    if isinstance(u, dict) and "found_count" in u:
        lines.append(f"Username found on {u['found_count']}/{u['sites_checked']} sites")
    e = results.get("email", {})
    if isinstance(e, dict):
        b = e.get("breaches", {})
        if isinstance(b, dict) and "breached" in b:
            lines.append(f"Breached: {b['breached']} ({b.get('count', 0)} breaches)")
    return lines


def main() -> int:
    args = parse_args()
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.INFO,
                        format="%(message)s")
    logging.getLogger("urllib3").setLevel(logging.ERROR)  # hide retry chatter
    if not args.quiet:
        print(BANNER)

    target = args.target.strip()
    ttype = detect_target_type(target) if args.type == "auto" else args.type

    if args.modules:
        selected = [m.strip() for m in args.modules.split(",") if m.strip()]
        unknown = [m for m in selected if m not in MODULES]
        if unknown:
            print(f"Unknown module(s): {', '.join(unknown)}. Available: {', '.join(MODULES)}")
            return 2
    else:
        selected = TARGET_MODULES[ttype]

    # Modules expect a bare domain/host, so strip any scheme and trailing path.
    if ttype == "domain":
        target = target.removeprefix("https://").removeprefix("http://").split("/")[0]

    log.info("Target: %s (type: %s)", target, ttype)
    log.info("Modules: %s\n", ", ".join(selected))

    results = {}
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(run_module, m, target): m for m in selected}
        for fut in as_completed(futures):
            name, data, secs = fut.result()
            results[name] = data
            failed = isinstance(data, dict) and (
                "error" in data
                or any(isinstance(v, dict) and "error" in v for v in data.values())
            )
            log.info("[%s] %-9s finished in %ss%s", "!" if failed else "+", name, secs,
                     "  (some lookups failed, see report)" if failed else "")

    results = {m: results[m] for m in selected}  # keep a stable order
    now = datetime.now(timezone.utc)
    report = {
        "target": target,
        "type": ttype,
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "timestamp": now.strftime("%Y%m%d_%H%M%S"),
        "results": results,
    }

    formats = {f.strip().lower() for f in args.format.split(",") if f.strip()}
    saved = save_reports(report, args.output, formats)

    if not args.quiet:
        print("\nSummary")
        print("-------")
        for line in summarize(results) or ["No headline findings (see report for details)."]:
            print(f"  - {line}")
        print("\nReports saved:")
        for path in saved:
            print(f"  {path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)

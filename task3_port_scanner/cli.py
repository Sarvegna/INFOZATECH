"""
cli.py  –  Task 3: Port Scanner (command-line interface)
=========================================================
⚠️  ETHICAL USE NOTICE:
   Only scan hosts you own or have explicit written permission to scan.

Usage:
  python cli.py --host 127.0.0.1
  python cli.py --host 192.168.1.1 --start 1 --end 1024
  python cli.py --host localhost --ports 22,80,443,8080

Options:
  --host      Target hostname or IP (required)
  --start     Start of port range (default: scans DEFAULT_PORTS)
  --end       End of port range (inclusive, default: scans DEFAULT_PORTS)
  --ports     Comma-separated list of specific ports
  --timeout   Per-port timeout in seconds (default: 0.5)
  --workers   Max concurrent threads (default: 100)
  --open-only Show only open ports
"""

import argparse
import sys
import time
from pathlib import Path

from scanner import (
    scan_ports,
    is_allowed_target,
    resolve_host,
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT,
    MAX_WORKERS,
    PortResult,
)

# ---------------------------------------------------------------------------
# ANSI helpers
# ---------------------------------------------------------------------------
USE_COLOR = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
RESET   = "\033[0m"   if USE_COLOR else ""
RED     = "\033[91m"  if USE_COLOR else ""
GREEN   = "\033[92m"  if USE_COLOR else ""
YELLOW  = "\033[93m"  if USE_COLOR else ""
CYAN    = "\033[96m"  if USE_COLOR else ""
BOLD    = "\033[1m"   if USE_COLOR else ""
DIM     = "\033[2m"   if USE_COLOR else ""


def _banner() -> None:
    print(f"\n{CYAN}{BOLD}╔══════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║      PORT SCANNER  v1.0  (Educational)      ║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════╝{RESET}\n")


def _warning_and_confirm(host: str) -> bool:
    """
    Show the ethical-use warning and require explicit confirmation.
    Returns True if the user confirms they are authorized to scan.
    """
    print(f"{YELLOW}{BOLD}  ⚠  IMPORTANT – READ BEFORE CONTINUING  ⚠{RESET}")
    print()
    print(f"  {YELLOW}This tool performs a TCP connect scan on the target host.{RESET}")
    print(f"  {YELLOW}Scanning systems without authorization may be ILLEGAL.{RESET}")
    print(f"  {YELLOW}Only scan hosts you OWN or have EXPLICIT permission to scan.{RESET}")
    print()
    print(f"  Target: {BOLD}{host}{RESET}")
    print()
    try:
        answer = input(
            f"  {BOLD}I confirm I am authorized to scan this target. [yes/NO]: {RESET}"
        ).strip().lower()
    except (KeyboardInterrupt, EOFError):
        print()
        return False
    return answer in ("yes", "y")


def _status_colored(status: str) -> str:
    """Return the status string wrapped in its colour."""
    colors = {
        "Open":     GREEN,
        "Closed":   RED,
        "Filtered": YELLOW,
    }
    color = colors.get(status, "")
    return f"{color}{status}{RESET}"


def _print_result_row(result: PortResult) -> None:
    """Print a single port result as a formatted table row."""
    service_col = result.service if result.service else "Unknown"
    print(
        f"  {result.port:<7} "
        f"{_status_colored(result.status):<20} "
        f"{service_col}"
    )


def main() -> None:
    """Parse arguments, validate target, run scan, print results."""
    _banner()

    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="TCP port scanner — educational, authorized targets only.",
    )
    parser.add_argument("--host",      required=True,  help="Target hostname or IP")
    parser.add_argument("--start",     type=int,       help="Start of port range")
    parser.add_argument("--end",       type=int,       help="End of port range (inclusive)")
    parser.add_argument("--ports",     type=str,       help="Comma-separated port list")
    parser.add_argument("--timeout",   type=float, default=DEFAULT_TIMEOUT,
                        help=f"Per-port timeout in seconds (default {DEFAULT_TIMEOUT})")
    parser.add_argument("--workers",   type=int,   default=MAX_WORKERS,
                        help=f"Max threads (default {MAX_WORKERS})")
    parser.add_argument("--open-only", action="store_true",
                        help="Only display open ports")
    args = parser.parse_args()

    # --- Validate target ---
    if not is_allowed_target(args.host):
        print(
            f"\n  {RED}ERROR: '{args.host}' is not in an allowed range.{RESET}\n"
            f"  {YELLOW}This tool only scans localhost and private IP ranges "
            f"(10.x, 172.16-31.x, 192.168.x).{RESET}\n"
        )
        sys.exit(1)

    # --- Resolve hostname ---
    try:
        resolved_ip = resolve_host(args.host)
    except Exception as exc:
        print(f"\n  {RED}DNS resolution failed for '{args.host}': {exc}{RESET}\n")
        sys.exit(1)

    # --- Authorization confirmation (every run) ---
    if not _warning_and_confirm(f"{args.host} ({resolved_ip})"):
        print(f"\n  {YELLOW}Scan cancelled.{RESET}\n")
        sys.exit(0)

    # --- Build port list ---
    if args.ports:
        try:
            ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
        except ValueError:
            print(f"\n  {RED}Invalid port list: '{args.ports}'{RESET}\n")
            sys.exit(1)
    elif args.start and args.end:
        if args.start < 1 or args.end > 65535 or args.start > args.end:
            print(f"\n  {RED}Invalid port range: {args.start}–{args.end}{RESET}\n")
            sys.exit(1)
        ports = list(range(args.start, args.end + 1))
    else:
        ports = DEFAULT_PORTS

    # --- Run scan ---
    print(f"\n  {BOLD}Target:{RESET}  {args.host} ({resolved_ip})")
    print(f"  {BOLD}Ports:{RESET}   {len(ports)} ports to scan")
    print(f"  {BOLD}Timeout:{RESET} {args.timeout}s per port")
    print()
    print(f"  {'Port':<7} {'Status':<12} {'Service'}")
    print(f"  {'─'*7} {'─'*12} {'─'*20}")

    start_time = time.monotonic()
    results: list[PortResult] = []

    for result in scan_ports(
        host=resolved_ip,
        ports=ports,
        timeout=args.timeout,
        max_workers=args.workers,
    ):
        results.append(result)
        if args.open_only and result.status != "Open":
            continue
        _print_result_row(result)

    elapsed = time.monotonic() - start_time

    # Summary
    open_count     = sum(1 for r in results if r.status == "Open")
    closed_count   = sum(1 for r in results if r.status == "Closed")
    filtered_count = sum(1 for r in results if r.status == "Filtered")

    print()
    print(f"  {DIM}{'─' * 55}{RESET}")
    print(
        f"  Scanned {len(ports)} ports in {elapsed:.1f}s  |  "
        f"{GREEN}Open: {open_count}{RESET}  "
        f"{RED}Closed: {closed_count}{RESET}  "
        f"{YELLOW}Filtered: {filtered_count}{RESET}"
    )
    print()


if __name__ == "__main__":
    main()

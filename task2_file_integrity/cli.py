"""
cli.py  –  Task 2: File Integrity Checker (command-line interface)
==================================================================
Two sub-commands:
  python cli.py baseline <folder>   –  Create / update baseline snapshot
  python cli.py check    <folder>   –  Compare folder against baseline

The baseline JSON is saved inside the target folder as:
  integrity_baseline.json

Usage examples:
  python cli.py baseline ./my_project
  python cli.py check    ./my_project
"""

import sys
from pathlib import Path

from integrity import (
    create_baseline,
    load_baseline,
    check_integrity,
    DEFAULT_BASELINE_NAME,
    CheckResult,
)

# ---------------------------------------------------------------------------
# ANSI colour helpers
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
    """Print the tool banner."""
    print(f"\n{CYAN}{BOLD}╔══════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║      FILE INTEGRITY CHECKER  v1.0           ║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════╝{RESET}\n")


def _print_result(result: CheckResult) -> None:
    """
    Print a formatted integrity-check report to stdout.

    Uses colour coding:
      Red    → Modified  (possible tampering)
      Yellow → Added     (new files since baseline)
      Green  → Deleted   (removed since baseline)
      Cyan   → Errors    (could not be read)
    """
    sep = f"{DIM}{'─' * 55}{RESET}"
    print(sep)
    print(
        f"  Files checked:   {BOLD}{result.total}{RESET}  |  "
        f"{RED}Modified: {len(result.modified)}{RESET}  |  "
        f"{YELLOW}Added: {len(result.added)}{RESET}  |  "
        f"{GREEN}Deleted: {len(result.deleted)}{RESET}"
    )
    if result.errors:
        print(f"  {CYAN}Unreadable: {len(result.errors)}{RESET}")
    print(sep)

    if result.modified:
        print(f"\n  {RED}{BOLD}⚠  MODIFIED (hash changed — possible tampering):{RESET}")
        for path in result.modified:
            print(f"    {RED}✘ {path}{RESET}")

    if result.added:
        print(f"\n  {YELLOW}{BOLD}+  ADDED (new files since baseline):{RESET}")
        for path in result.added:
            print(f"    {YELLOW}+ {path}{RESET}")

    if result.deleted:
        print(f"\n  {GREEN}{BOLD}-  DELETED (missing since baseline):{RESET}")
        for path in result.deleted:
            print(f"    {GREEN}- {path}{RESET}")

    if result.errors:
        print(f"\n  {CYAN}{BOLD}?  UNREADABLE (skipped):{RESET}")
        for path in result.errors:
            print(f"    {CYAN}? {path}{RESET}")

    total_issues = len(result.modified) + len(result.added) + len(result.deleted)
    print()
    if total_issues == 0:
        print(f"  {GREEN}{BOLD}✔  All files match the baseline. No changes detected.{RESET}")
    else:
        print(
            f"  {YELLOW}{BOLD}⚠  {total_issues} change(s) detected. "
            f"Investigate if unexpected.{RESET}"
        )
    print()


def cmd_baseline(folder: Path) -> int:
    """
    'baseline' sub-command: hash every file in `folder` and save the snapshot.

    Returns 0 on success, 1 on error.
    """
    print(f"  {BOLD}Creating baseline for:{RESET} {folder}")
    print(f"  {DIM}Reading files and computing SHA-256 hashes…{RESET}\n")

    try:
        baseline = create_baseline(folder)
    except NotADirectoryError as exc:
        print(f"\n  {RED}ERROR: {exc}{RESET}")
        return 1
    except PermissionError as exc:
        print(f"\n  {RED}ERROR: Cannot write baseline file — {exc}{RESET}")
        return 1

    output = folder / DEFAULT_BASELINE_NAME
    print(
        f"\n  {GREEN}{BOLD}✔ Baseline created:{RESET} {output}\n"
        f"  {DIM}Files hashed: {len(baseline):,}{RESET}"
    )
    return 0


def cmd_check(folder: Path) -> int:
    """
    'check' sub-command: compare the current folder state against the saved baseline.

    Returns 0 if no changes detected, 1 if changes found or error.
    """
    baseline_path = folder / DEFAULT_BASELINE_NAME
    print(f"  {BOLD}Checking integrity of:{RESET} {folder}")
    print(f"  {DIM}Loading baseline from: {baseline_path}{RESET}\n")

    try:
        baseline = load_baseline(baseline_path)
    except FileNotFoundError as exc:
        print(f"\n  {RED}ERROR: {exc}{RESET}")
        return 1
    except ValueError as exc:
        print(f"\n  {RED}ERROR: {exc}{RESET}")
        return 1

    print(f"  {DIM}Loaded {len(baseline):,} entries. Scanning folder…{RESET}\n")

    result = check_integrity(folder, baseline)
    _print_result(result)

    has_changes = bool(result.modified or result.added or result.deleted)
    return 1 if has_changes else 0


def _usage() -> None:
    """Print usage instructions."""
    print(f"  {BOLD}Usage:{RESET}")
    print("    python cli.py baseline <folder>   — create/update baseline")
    print("    python cli.py check    <folder>   — compare against baseline")
    print()


def main() -> None:
    """Entry point: parse sub-command and dispatch."""
    _banner()

    if len(sys.argv) < 3:
        _usage()
        sys.exit(1)

    sub_command = sys.argv[1].lower()
    folder_arg  = Path(sys.argv[2]).resolve()

    if sub_command == "baseline":
        exit_code = cmd_baseline(folder_arg)
    elif sub_command == "check":
        exit_code = cmd_check(folder_arg)
    else:
        print(f"  {RED}Unknown sub-command: '{sub_command}'{RESET}\n")
        _usage()
        exit_code = 1

    sys.exit(exit_code)


if __name__ == "__main__":
    main()

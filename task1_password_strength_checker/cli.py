"""
cli.py  –  Task 1: Password Strength Checker (command-line interface)
======================================================================
Run from the task1_password_checker folder:

    python cli.py

The password is read with getpass so it is NEVER echoed to the terminal.
It is NEVER stored, logged, or written to disk.
"""

import sys
from getpass import getpass

from checker import analyze_password, load_blocklist, PasswordResult


# ---------------------------------------------------------------------------
# Terminal colour helpers (ANSI codes – fall back gracefully on Windows)
# ---------------------------------------------------------------------------
def _supports_color() -> bool:
    """Return True if the terminal probably supports ANSI colour codes."""
    # On Windows, ANSI is supported in Windows Terminal and modern cmd/PowerShell
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


USE_COLOR = _supports_color()

RESET  = "\033[0m"   if USE_COLOR else ""
RED    = "\033[91m"  if USE_COLOR else ""
YELLOW = "\033[93m"  if USE_COLOR else ""
GREEN  = "\033[92m"  if USE_COLOR else ""
CYAN   = "\033[96m"  if USE_COLOR else ""
BOLD   = "\033[1m"   if USE_COLOR else ""
DIM    = "\033[2m"   if USE_COLOR else ""


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------
def _strength_bar(score: int, width: int = 30) -> str:
    """
    Build an ASCII progress bar showing password strength.

    Example output:  [████████████░░░░░░░░░░░░░░░░░░] 42%
    """
    filled = int(round(width * score / 100))
    bar = "█" * filled + "░" * (width - filled)
    color = RED if score < 40 else YELLOW if score < 70 else GREEN
    return f"{color}[{bar}]{RESET} {BOLD}{score}%{RESET}"


def _label_colored(label: str) -> str:
    """Return the strength label wrapped in its appropriate colour."""
    colors = {"Weak": RED, "Medium": YELLOW, "Strong": GREEN}
    color = colors.get(label, "")
    return f"{BOLD}{color}{label}{RESET}"


def _print_rule(description: str, passed: bool) -> None:
    """Print a single rule with a coloured pass/fail indicator."""
    icon  = f"{GREEN}✔{RESET}" if passed else f"{RED}✘{RESET}"
    print(f"  {icon}  {description}")


# ---------------------------------------------------------------------------
# Main report printer
# ---------------------------------------------------------------------------
def print_report(result: PasswordResult) -> None:
    """
    Print the full analysis report to stdout.
    The PasswordResult object contains NO reference to the original password.
    """
    sep = f"{DIM}{'─' * 55}{RESET}"
    print()
    print(f"{CYAN}{BOLD}╔══════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║      PASSWORD STRENGTH CHECKER  v1.0        ║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════╝{RESET}")
    print()

    # Strength bar
    print(f"  Strength:  {_strength_bar(result.score)}")
    print(f"  Rating:    {_label_colored(result.label)}")
    print()
    print(sep)

    # Metrics
    print(f"  {BOLD}Length:{RESET}      {result.length} characters")
    print(f"  {BOLD}Entropy:{RESET}     {result.entropy:.1f} bits  "
          f"{DIM}(theoretical upper bound){RESET}")
    print(f"  {BOLD}Charset:{RESET}     {result.charset_size} possible characters")
    print(f"  {BOLD}~Crack time:{RESET} {result.crack_time_label}  "
          f"{DIM}(rough estimate, 1B guesses/sec offline){RESET}")
    print()
    print(sep)

    # Rule checklist
    print(f"  {BOLD}Rule Checklist:{RESET}")
    for desc, passed in result.rules:
        _print_rule(desc, passed)
    print()
    print(sep)

    # Improvement suggestions
    print(f"  {BOLD}Improvement Suggestions:{RESET}")
    for suggestion in result.suggestions:
        print(f"    {suggestion}")
    print()
    print(sep)

    # Disclaimer
    print(
        f"  {DIM}⚠  Crack time is a rough estimate based on theoretical brute force{RESET}"
    )
    print(
        f"  {DIM}   against an unsalted hash. Real security depends on the hashing{RESET}"
    )
    print(
        f"  {DIM}   algorithm, attacker resources, and dictionary/rule attacks.{RESET}"
    )
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main() -> None:
    """
    Entry point for the CLI tool.
    Loops until the user quits so they can test multiple passwords
    without restarting the program.
    """
    print(f"\n{CYAN}Password Strength Checker{RESET} — Educational Tool")
    print(f"{DIM}Your password is never stored, logged, or sent anywhere.{RESET}\n")

    # Load the blocklist once so it is not re-read on every loop iteration
    blocklist = load_blocklist()
    if blocklist:
        print(f"  {DIM}Loaded {len(blocklist):,} common passwords for blocklist check.{RESET}")
    else:
        print(f"  {YELLOW}⚠ Common-password blocklist not found. Blocklist check skipped.{RESET}")

    while True:
        print()
        try:
            # getpass hides the input so it does not appear on screen
            password = getpass("  Enter password to check (Ctrl+C to quit): ")
        except (KeyboardInterrupt, EOFError):
            print(f"\n\n  {DIM}Goodbye!{RESET}\n")
            sys.exit(0)

        # Empty input guard
        if not password:
            print(f"  {YELLOW}⚠ No password entered. Try again.{RESET}")
            continue

        result = analyze_password(password, blocklist)
        print_report(result)

        # Ask whether to check another
        try:
            again = input("  Check another password? [Y/n]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print(f"\n  {DIM}Goodbye!{RESET}\n")
            sys.exit(0)

        if again in ("n", "no", "q", "quit", "exit"):
            print(f"\n  {DIM}Goodbye!{RESET}\n")
            break


if __name__ == "__main__":
    main()

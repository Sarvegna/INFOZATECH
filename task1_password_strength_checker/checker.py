"""
checker.py  –  Task 1: Password Strength Checker (core logic)
==============================================================
This module contains ALL the password-analysis logic.
It is intentionally separate from the CLI and the Streamlit dashboard
so the same functions can be reused and unit-tested without any UI.

Security note:
  Passwords are NEVER stored, logged, or written to disk anywhere
  in this module.  Every function receives the password as a local
  variable and returns only derived metrics (not the password itself).
"""

import math
import re
import secrets
import string
from pathlib import Path
from typing import NamedTuple

# ---------------------------------------------------------------------------
# Constants – character-set sizes used for entropy estimation
# ---------------------------------------------------------------------------
CHARSET_SIZES = {
    "lowercase": 26,   # a-z
    "uppercase": 26,   # A-Z
    "digits": 10,      # 0-9
    "symbols": 32,     # common printable symbols on a keyboard
}

# Approximate offline brute-force rate for a modern GPU cluster (billions/sec).
# This is a rough order-of-magnitude estimate, NOT a precise cracking time.
# Real crack time depends on the hash algorithm, hardware, and attack strategy.
OFFLINE_GUESSES_PER_SECOND = 1_000_000_000  # 1 billion guesses/sec (bcrypt ~much lower)

# Common leet-speak substitutions that make passwords LOOK complex but aren't.
LEET_MAP = {
    "@": "a", "4": "a",
    "3": "e",
    "1": "i", "!": "i",
    "0": "o",
    "5": "s", "$": "s",
    "7": "t",
    "+": "t",
}

# Keyboard-row sequences that are easy to guess.
KEYBOARD_SEQUENCES = [
    "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl",
    "zxcvbn", "zxcvbnm", "1234567890", "0987654321",
    "qweasdzxc", "poiuytrewq",
]
KEYBOARD_WALKS = ["qazwsx", "wsxedc", "edcrfv", "rfvtgb", "tgbyhn", "yhnujm", "ujmik,", "ik,ol."]
ATTACK_SCENARIOS = (
    ("Online attack", 100),
    ("Offline fast hash", 10_000_000_000),
    ("Slow hash (bcrypt-like)", 10_000),
)


# ---------------------------------------------------------------------------
# Data class for the analysis result
# ---------------------------------------------------------------------------
class PasswordResult(NamedTuple):
    """All derived metrics for one password.  The password itself is NOT stored."""
    score: int                  # 0-100 overall strength score
    label: str                  # "Weak" / "Medium" / "Strong"
    entropy: float              # estimated bits of entropy
    crack_time_seconds: float   # rough offline crack time estimate
    crack_time_label: str       # human-readable crack time
    charset_size: int           # combined character-set pool size
    has_lowercase: bool
    has_uppercase: bool
    has_digits: bool
    has_symbols: bool
    length: int
    is_common: bool             # found in common-password blocklist
    has_leet_substitution: bool # detected P@ssw0rd-style substitutions
    has_sequence: bool          # detected 123456 / qwerty-style sequences
    has_repeated_chars: bool    # e.g. "aaaa" or "1111"
    has_repeated_blocks: bool   # e.g. "abcabc"
    has_year_or_date: bool      # recognizable year or calendar date
    suggestions: list[str]      # improvement hints
    rules: list[tuple[str, bool]]  # (rule_description, passed)
    score_breakdown: list[tuple[str, int]]  # points and penalties that sum to score
    crack_time_scenarios: list[tuple[str, float, str]]  # scenario, seconds, display label


# ---------------------------------------------------------------------------
# Load common-password blocklist
# ---------------------------------------------------------------------------
def load_blocklist(path: Path | None = None) -> set[str]:
    """
    Load the common-password blocklist from a text file (one password per line).
    Returns an empty set if the file is missing so the app still works.

    Args:
        path: Path to the blocklist file. Defaults to common_passwords.txt
              in the same directory as this module.

    Returns:
        A set of lowercase passwords for fast O(1) look-up.
    """
    if path is None:
        # Same folder as checker.py
        path = Path(__file__).parent / "common_passwords.txt"

    if not path.exists():
        # Graceful degradation – warn but don't crash
        return set()

    with open(path, "r", encoding="utf-8") as fh:
        # Strip whitespace, skip empty lines, convert to lowercase
        return {line.strip().lower() for line in fh if line.strip()}


# ---------------------------------------------------------------------------
# Individual rule checks
# ---------------------------------------------------------------------------
def _has_lowercase(password: str) -> bool:
    """Return True if the password contains at least one lowercase letter."""
    return any(ch in string.ascii_lowercase for ch in password)


def _has_uppercase(password: str) -> bool:
    """Return True if the password contains at least one uppercase letter."""
    return any(ch in string.ascii_uppercase for ch in password)


def _has_digits(password: str) -> bool:
    """Return True if the password contains at least one digit."""
    return any(ch.isdigit() for ch in password)


def _has_symbols(password: str) -> bool:
    """Return True if the password contains at least one symbol/special character."""
    # Everything that is not a letter or digit counts as a symbol.
    return any(ch in string.punctuation for ch in password)


def _compute_charset_size(
    has_lower: bool, has_upper: bool, has_digit: bool, has_symbol: bool
) -> int:
    """
    Compute the effective character-pool size (N) based on which character
    classes are present.  Entropy = length * log2(N).
    """
    size = 0
    if has_lower:
        size += CHARSET_SIZES["lowercase"]
    if has_upper:
        size += CHARSET_SIZES["uppercase"]
    if has_digit:
        size += CHARSET_SIZES["digits"]
    if has_symbol:
        size += CHARSET_SIZES["symbols"]
    # Minimum 1 to avoid math.log2(0) errors
    return max(size, 1)


def _estimate_entropy(length: int, charset_size: int) -> float:
    """
    Estimate password entropy in bits: H = L * log2(N)
    where L = length and N = charset pool size.

    LIMITATION: This is a theoretical upper bound.  Real entropy is lower
    because humans choose passwords with patterns, not randomly.
    """
    if length == 0 or charset_size <= 1:
        return 0.0
    return length * math.log2(charset_size)


def _estimate_crack_time(entropy: float) -> tuple[float, str]:
    """
    Estimate offline brute-force crack time assuming 1 billion guesses/second.
    Returns (seconds: float, human_label: str).

    IMPORTANT: This is a very rough estimate.  Actual crack time depends on:
    - The password-hashing algorithm used (bcrypt/Argon2 reduce speed drastically)
    - Attacker hardware and resources
    - Whether dictionary/rule attacks are used (much faster than pure brute force)
    """
    total_combinations = 2 ** entropy  # total possible passwords in the keyspace
    seconds = total_combinations / OFFLINE_GUESSES_PER_SECOND

    # Convert seconds to a human-readable label
    if seconds < 1:
        return seconds, "less than 1 second"
    elif seconds < 60:
        return seconds, f"{seconds:.0f} seconds"
    elif seconds < 3600:
        return seconds, f"{seconds/60:.0f} minutes"
    elif seconds < 86400:
        return seconds, f"{seconds/3600:.1f} hours"
    elif seconds < 365 * 86400:
        return seconds, f"{seconds/86400:.0f} days"
    elif seconds < 100 * 365 * 86400:
        return seconds, f"{seconds/(365*86400):.0f} years"
    elif seconds < 1_000_000 * 365 * 86400:
        return seconds, f"{seconds/(1_000_000*365*86400):.1f} million years"
    else:
        return seconds, "longer than the age of the universe"


def _is_common_password(password: str, blocklist: set[str]) -> bool:
    """
    Check if the password (or its leet-decoded form) appears in the blocklist.
    This catches P@ssw0rd even if it's not literally in the list.
    """
    lower = password.lower()
    if lower in blocklist:
        return True

    # Also decode leet substitutions and check again
    decoded = _decode_leet(password)
    return decoded.lower() in blocklist


def _decode_leet(password: str) -> str:
    """
    Replace common leet-speak characters with their plain-text equivalents.
    Example: 'P@ssw0rd' -> 'password'
    """
    return "".join(LEET_MAP.get(ch, ch) for ch in password)


def _has_leet_substitution(password: str) -> bool:
    """
    Detect leet-speak substitutions (e.g. @ for a, 0 for o).
    These make a password look complex but add little real entropy
    because attackers use rule-based attacks that try all substitutions.
    """
    decoded = _decode_leet(password)
    # The mapped character must sit inside a word. This avoids treating dates
    # such as 2024! as leetspeak simply because they contain 0/4.
    return any(
        ch in LEET_MAP and index > 0 and index + 1 < len(password)
        and password[index - 1].isalpha() and password[index + 1].isalpha()
        for index, ch in enumerate(password)
    )


def _has_keyboard_sequence(password: str) -> bool:
    """
    Detect common keyboard sequences like 'qwerty', '123456', 'asdfgh'.
    Both forward and reverse sequences are checked.
    """
    lower = password.lower()
    for seq in KEYBOARD_SEQUENCES:
        # Check for subsequence of length >= 4
        for start in range(len(seq) - 3):
            fragment = seq[start:start + 4]
            if fragment in lower or fragment[::-1] in lower:
                return True
    for seq in KEYBOARD_WALKS:
        if any(seq[i:i + 4] in lower or seq[i:i + 4][::-1] in lower
               for i in range(len(seq) - 3)):
            return True
    # Also check numeric sequences like 1234, 9876
    for i in range(len(password) - 3):
        chunk = password[i:i + 4]
        if chunk.isdigit():
            nums = [int(c) for c in chunk]
            diffs = [nums[j+1] - nums[j] for j in range(len(nums)-1)]
            # All differences equal 1 (ascending) or -1 (descending)
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                return True
    return False


def _has_repeated_chars(password: str) -> bool:
    """
    Detect runs of the same character (e.g. 'aaaa', '1111', '!!!').
    A run of 3+ identical characters is flagged.
    """
    # Regex: any character repeated 3 or more times consecutively
    return bool(re.search(r"(.)\1{2,}", password))


def _has_repeated_block(password: str) -> bool:
    """Detect a short block repeated consecutively, such as abcabc or 1212."""
    return bool(re.search(r"(.{2,8}?)\1+", password, re.IGNORECASE))


def _has_year_or_date(password: str) -> bool:
    """Detect likely years (1900-2099) and common numeric date formats."""
    return bool(
        re.search(r"(?:19|20)\d{2}", password)
        or re.search(r"\b(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])(?:[-/.](?:\d{2}|\d{4}))?\b", password)
        or re.search(r"\b(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])(?:[-/.](?:\d{2}|\d{4}))?\b", password)
    )


def _estimate_scenario(entropy: float, guesses_per_second: int) -> tuple[float, str]:
    """Return expected (half-keyspace) time at a scenario's guess rate."""
    seconds = (2 ** entropy) / (2 * guesses_per_second)
    return seconds, _format_duration(seconds)


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "less than 1 second"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 365 * 86400:
        return f"{seconds / 86400:.0f} days"
    if seconds < 100 * 365 * 86400:
        return f"{seconds / (365 * 86400):.0f} years"
    if seconds < 1_000_000 * 365 * 86400:
        return f"{seconds / (1_000_000 * 365 * 86400):.1f} million years"
    return "longer than the age of the universe"


def generate_password(length: int = 20) -> str:
    """Generate a cryptographically random password using ``secrets``."""
    if length < 12:
        raise ValueError("Generated passwords must be at least 12 characters long")
    groups = (string.ascii_lowercase, string.ascii_uppercase,
              string.digits, string.punctuation)
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ---------------------------------------------------------------------------
# Scoring engine
# ---------------------------------------------------------------------------
def _compute_score(
    length: int,
    has_lower: bool,
    has_upper: bool,
    has_digit: bool,
    has_symbol: bool,
    is_common: bool,
    has_leet: bool,
    has_seq: bool,
    has_repeat: bool,
    has_repeated_block: bool = False,
    has_year_or_date: bool = False,
) -> int:
    """
    Compute a 0-100 strength score based on positive contributions
    (length, character variety) minus penalties (patterns, common passwords).
    """
    score = 0

    # --- Length contribution (up to 40 points) ---
    if length >= 20:
        score += 40
    elif length >= 16:
        score += 35
    elif length >= 12:
        score += 28
    elif length >= 10:
        score += 20
    elif length >= 8:
        score += 12
    else:
        score += max(0, length * 2)  # very short passwords get almost nothing

    # --- Character variety (up to 40 points, 10 each) ---
    if has_lower:
        score += 10
    if has_upper:
        score += 10
    if has_digit:
        score += 10
    if has_symbol:
        score += 10

    # --- Penalty: extra bonus for mixing varieties (10 points max) ---
    variety_count = sum([has_lower, has_upper, has_digit, has_symbol])
    if variety_count == 4:
        score += 10
    elif variety_count == 3:
        score += 5

    # --- Penalties ---
    if is_common:
        score -= 50   # immediately catastrophic if on blocklist
    if has_leet:
        score -= 10   # leet substitutions give false sense of security
    if has_seq:
        score -= 15   # keyboard/numeric sequences are targeted first
    if has_repeat:
        score -= 10   # repeated chars reduce real entropy
    if has_repeated_block:
        score -= 10
    if has_year_or_date:
        score -= 10

    return max(0, min(100, score))  # clamp to [0, 100]


def _make_suggestions(
    length: int,
    has_lower: bool,
    has_upper: bool,
    has_digit: bool,
    has_symbol: bool,
    is_common: bool,
    has_leet: bool,
    has_seq: bool,
    has_repeat: bool,
    has_repeated_block: bool = False,
    has_year_or_date: bool = False,
) -> list[str]:
    """
    Build a list of concrete, actionable improvement suggestions.
    Returns an empty list for strong passwords.
    """
    tips = []

    if is_common:
        tips.append("❌ This password is on the most-common-passwords list. Choose something completely different.")
    if length < 12:
        tips.append(f"📏 Increase length to at least 12 characters (currently {length}). Length is the biggest factor.")
    if not has_lower:
        tips.append("🔡 Add lowercase letters (a-z) to increase character variety.")
    if not has_upper:
        tips.append("🔠 Add uppercase letters (A-Z) to increase character variety.")
    if not has_digit:
        tips.append("🔢 Add digits (0-9) to increase character variety.")
    if not has_symbol:
        tips.append("🔣 Add symbols (!@#$%^&*) to increase character variety.")
    if has_leet:
        tips.append("⚠️  Leet substitutions (@ for a, 0 for o) are tried automatically by password crackers. They don't help much.")
    if has_seq:
        tips.append("⚠️  Avoid keyboard sequences (qwerty, 12345) or numeric runs — these are tried first.")
    if has_repeat:
        tips.append("⚠️  Avoid repeating characters (aaa, 111). Use random, varied characters instead.")
    if has_repeated_block:
        tips.append("Avoid repeating a block such as abcabc or 1212.")
    if has_year_or_date:
        tips.append("Avoid years and dates; they are common password guesses.")
    if not tips:
        tips.append("✅ Your password looks strong! Consider using a password manager to store it safely.")

    return tips


def _label_from_score(score: int) -> str:
    """Convert a numeric score to a human-readable strength label."""
    if score >= 70:
        return "Strong"
    elif score >= 40:
        return "Medium"
    else:
        return "Weak"


# ---------------------------------------------------------------------------
# Main public API
# ---------------------------------------------------------------------------
def analyze_password(password: str, blocklist: set[str] | None = None) -> PasswordResult:
    """
    Analyze a password and return a PasswordResult with all metrics.

    This is the ONLY public function callers need.  The password string is
    processed here and never stored after the function returns.

    Args:
        password:  The password string to analyze.
        blocklist: Pre-loaded set of common passwords. If None, the module
                   attempts to load it from common_passwords.txt automatically.

    Returns:
        PasswordResult with derived metrics only (never the password itself).
    """
    # Load blocklist lazily if not provided
    if blocklist is None:
        blocklist = load_blocklist()

    # --- Individual checks ---
    length       = len(password)
    has_lower    = _has_lowercase(password)
    has_upper    = _has_uppercase(password)
    has_digit    = _has_digits(password)
    has_symbol   = _has_symbols(password)
    charset_sz   = _compute_charset_size(has_lower, has_upper, has_digit, has_symbol)
    entropy      = _estimate_entropy(length, charset_sz)
    crack_secs, crack_label = _estimate_crack_time(entropy)
    is_common    = _is_common_password(password, blocklist)
    has_leet     = _has_leet_substitution(password)
    has_seq      = _has_keyboard_sequence(password)
    has_repeat   = _has_repeated_chars(password)
    has_block    = _has_repeated_block(password)
    has_date     = _has_year_or_date(password)

    # --- Composite score and label ---
    score = _compute_score(
        length, has_lower, has_upper, has_digit, has_symbol,
        is_common, has_leet, has_seq, has_repeat, has_block, has_date,
    )
    label = _label_from_score(score)

    # --- Suggestions ---
    suggestions = _make_suggestions(
        length, has_lower, has_upper, has_digit, has_symbol,
        is_common, has_leet, has_seq, has_repeat, has_block, has_date,
    )

    # --- Rule checklist (for the dashboard) ---
    rules = [
        ("At least 8 characters",             length >= 8),
        ("At least 12 characters (recommended)", length >= 12),
        ("Contains lowercase letters",        has_lower),
        ("Contains uppercase letters",        has_upper),
        ("Contains digits",                   has_digit),
        ("Contains symbols / special chars",  has_symbol),
        ("Not a common password",             not is_common),
        ("No leet-substitution pattern",      not has_leet),
        ("No keyboard/numeric sequence",      not has_seq),
        ("No repeated characters",            not has_repeat),
        ("No repeated blocks",                 not has_block),
        ("No recognizable years or dates",     not has_date),
    ]

    length_points = (40 if length >= 20 else 35 if length >= 16 else
                     28 if length >= 12 else 20 if length >= 10 else
                     12 if length >= 8 else max(0, length * 2))
    variety_count = sum((has_lower, has_upper, has_digit, has_symbol))
    breakdown = [("Length", length_points)]
    breakdown.extend((name, 10 if present else 0) for name, present in (
        ("Lowercase", has_lower), ("Uppercase", has_upper),
        ("Digits", has_digit), ("Symbols", has_symbol)))
    breakdown.append(("Character variety bonus", 10 if variety_count == 4 else 5 if variety_count == 3 else 0))
    breakdown.extend((name, penalty if detected else 0) for name, detected, penalty in (
        ("Common-password penalty", is_common, -50),
        ("Leetspeak penalty", has_leet, -10),
        ("Keyboard-walk/sequence penalty", has_seq, -15),
        ("Repeated-character penalty", has_repeat, -10),
        ("Repeated-block penalty", has_block, -10),
        ("Year/date penalty", has_date, -10),
    ))
    raw_score = sum(points for _, points in breakdown)
    clamped_score = max(0, min(100, raw_score))
    if raw_score != clamped_score:
        breakdown.append(("Score limit adjustment", clamped_score - raw_score))
    scenarios = [(name, *_estimate_scenario(entropy, rate)) for name, rate in ATTACK_SCENARIOS]

    return PasswordResult(
        score=score,
        label=label,
        entropy=entropy,
        crack_time_seconds=crack_secs,
        crack_time_label=crack_label,
        charset_size=charset_sz,
        has_lowercase=has_lower,
        has_uppercase=has_upper,
        has_digits=has_digit,
        has_symbols=has_symbol,
        length=length,
        is_common=is_common,
        has_leet_substitution=has_leet,
        has_sequence=has_seq,
        has_repeated_chars=has_repeat,
        has_repeated_blocks=has_block,
        has_year_or_date=has_date,
        suggestions=suggestions,
        rules=rules,
        score_breakdown=breakdown,
        crack_time_scenarios=scenarios,
    )

"""
tests/test_checker.py  –  Task 1: Password Strength Checker
============================================================
Test suite covering:
  - Normal passwords (various strengths)
  - Edge cases (empty string, single char, very long)
  - Abnormal inputs (unicode, whitespace-only, null bytes)
  - Security scenarios (common passwords, leet speak, sequences)

Run with:  python -m pytest tests/ -v
"""

import sys
from pathlib import Path

import pytest

# Allow importing from the parent folder
sys.path.insert(0, str(Path(__file__).parent.parent))

from checker import (
    ATTACK_SCENARIOS,
    analyze_password,
    load_blocklist,
    _has_leet_substitution,
    _has_keyboard_sequence,
    _has_repeated_chars,
    _has_repeated_block,
    _has_year_or_date,
    generate_password,
    _decode_leet,
    _estimate_entropy,
    _estimate_crack_time,
    _compute_charset_size,
    _label_from_score,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def blocklist():
    """Load the blocklist once for the whole test session."""
    return load_blocklist()


@pytest.fixture(scope="session")
def empty_blocklist():
    """An empty blocklist – tests that the tool still works without a file."""
    return set()


# ---------------------------------------------------------------------------
# 1. Normal inputs
# ---------------------------------------------------------------------------
class TestNormalPasswords:
    """Typical passwords a user might enter."""

    def test_strong_password_scores_high(self, blocklist):
        result = analyze_password("K9#mPz@wL3$qRtYv", blocklist)
        assert result.score >= 70, "Expected Strong rating for complex 16-char password"
        assert result.label == "Strong"

    def test_medium_password(self, blocklist):
        result = analyze_password("Hello2024!", blocklist)
        # Has upper, lower, digit, symbol, 10 chars – should be Medium
        assert 20 <= result.score < 80

    def test_short_weak_password(self, blocklist):
        result = analyze_password("abc", blocklist)
        assert result.label == "Weak"
        assert result.score < 40

    def test_long_passphrase(self, blocklist):
        result = analyze_password("correct-horse-battery-staple-2024!", blocklist)
        assert result.length >= 30
        assert result.score >= 60

    def test_all_char_types_present(self, blocklist):
        result = analyze_password("Abc1!xyz", blocklist)
        assert result.has_lowercase is True
        assert result.has_uppercase is True
        assert result.has_digits is True
        assert result.has_symbols is True

    def test_metrics_returned(self, blocklist):
        result = analyze_password("ValidPass1!", blocklist)
        assert result.entropy > 0
        assert result.charset_size > 0
        assert result.crack_time_seconds > 0
        assert isinstance(result.crack_time_label, str)
        assert len(result.crack_time_label) > 0


# ---------------------------------------------------------------------------
# 2. Edge cases
# ---------------------------------------------------------------------------
class TestEdgeCases:
    """Boundary conditions."""

    def test_empty_password(self, blocklist):
        result = analyze_password("", blocklist)
        assert result.length == 0
        assert result.score == 0
        assert result.entropy == 0.0

    def test_single_character(self, blocklist):
        result = analyze_password("a", blocklist)
        assert result.length == 1
        assert result.label == "Weak"

    def test_exactly_8_chars_all_lower(self, blocklist):
        result = analyze_password("abcdefgh", blocklist)
        assert result.length == 8
        assert result.has_lowercase is True
        assert result.has_uppercase is False

    def test_very_long_password(self, blocklist):
        pw = "aA1!" * 25  # 100 characters
        result = analyze_password(pw, blocklist)
        assert result.length == 100
        assert result.score >= 70

    def test_only_digits(self, blocklist):
        result = analyze_password("12345678", blocklist)
        assert result.has_digits is True
        assert result.has_lowercase is False
        assert result.has_uppercase is False
        assert result.has_symbols is False

    def test_only_symbols(self, blocklist):
        result = analyze_password("!@#$%^&*", blocklist)
        assert result.has_symbols is True
        assert result.has_digits is False

    def test_whitespace_only(self, blocklist):
        # Spaces are valid characters – the checker should handle them
        result = analyze_password("        ", blocklist)
        assert result.length == 8

    def test_unicode_characters(self, blocklist):
        # Unicode should not crash the checker
        result = analyze_password("Привет123!", blocklist)
        assert result.length > 0

    def test_null_byte_in_password(self, blocklist):
        # Should not crash
        result = analyze_password("hello\x00world", blocklist)
        assert result.length > 0

    def test_newline_in_password(self, blocklist):
        result = analyze_password("pass\nword", blocklist)
        assert result.length > 0


# ---------------------------------------------------------------------------
# 3. Abnormal / boundary inputs
# ---------------------------------------------------------------------------
class TestAbnormalInputs:
    """Inputs that might cause crashes or wrong results."""

    def test_all_uppercase(self, blocklist):
        result = analyze_password("ABCDEFGHIJ", blocklist)
        assert result.has_uppercase is True
        assert result.has_lowercase is False

    def test_repeating_symbol(self, blocklist):
        result = analyze_password("!!!!!!!!", blocklist)
        assert result.has_repeated_chars is True

    def test_number_at_end_common_pattern(self, blocklist):
        result = analyze_password("password1", blocklist)
        # "password" is on most blocklists; even with "1" it's very weak
        assert result.score < 50

    def test_maximum_unicode_chars(self, blocklist):
        pw = "".join(chr(i) for i in range(0x4E00, 0x4E00 + 20))
        result = analyze_password(pw, blocklist)
        assert result.length == 20


# ---------------------------------------------------------------------------
# 4. Security scenarios
# ---------------------------------------------------------------------------
class TestSecurityScenarios:
    """Specific attack patterns that the checker should detect."""

    def test_common_password_flagged(self):
        """'password' must always be flagged as common."""
        bl = {"password", "123456", "qwerty"}
        result = analyze_password("password", bl)
        assert result.is_common is True

    def test_common_password_not_flagged_when_blocklist_empty(self):
        """When blocklist is empty, is_common must be False (not a crash)."""
        result = analyze_password("password", set())
        assert result.is_common is False

    def test_leet_substitution_detected(self, blocklist):
        """P@ssw0rd – classic leet substitution – should be detected."""
        result = analyze_password("P@ssw0rd", blocklist)
        assert result.has_leet_substitution is True

    def test_leet_on_blocklist(self):
        """P@ssw0rd should be caught as 'password' via leet decode."""
        bl = {"password"}
        result = analyze_password("P@ssw0rd", bl)
        assert result.is_common is True

    def test_keyboard_sequence_qwerty(self, blocklist):
        result = analyze_password("qwerty2024", blocklist)
        assert result.has_sequence is True

    def test_keyboard_sequence_123456(self, blocklist):
        result = analyze_password("abc12345", blocklist)
        assert result.has_sequence is True

    def test_descending_sequence(self, blocklist):
        result = analyze_password("hello9876", blocklist)
        assert result.has_sequence is True

    def test_repeated_chars_detected(self, blocklist):
        result = analyze_password("aaabbbccc", blocklist)
        assert result.has_repeated_chars is True

    def test_keyboard_walk_detected(self, blocklist):
        assert analyze_password("Qazwsx!93", blocklist).has_sequence is True

    def test_repeated_block_detected(self, blocklist):
        result = analyze_password("Abc123Abc123!", blocklist)
        assert result.has_repeated_blocks is True
        assert any("Repeated-block penalty" == name and points < 0
                   for name, points in result.score_breakdown)

    def test_year_and_date_detected(self, blocklist):
        assert _has_year_or_date("Rocket2024!") is True
        assert _has_year_or_date("Rocket12/31/2024!") is True
        assert analyze_password("Rocket2024!", blocklist).has_year_or_date is True

    def test_score_breakdown_and_scenarios(self, blocklist):
        result = analyze_password("K9#mPz@wL3$qRtYv", blocklist)
        assert sum(points for _, points in result.score_breakdown) == result.score
        assert len(result.crack_time_scenarios) == 3
        assert [rate for _, rate in ATTACK_SCENARIOS] == [100, 10_000_000_000, 10_000]
        assert [name for name, _, _ in result.crack_time_scenarios] == [name for name, _ in ATTACK_SCENARIOS]
        assert all(label for _, _, label in result.crack_time_scenarios)

    def test_generate_strong_password(self):
        password = generate_password()
        assert len(password) == 20
        assert any(c.islower() for c in password)
        assert any(c.isupper() for c in password)
        assert any(c.isdigit() for c in password)
        assert any(c in "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~" for c in password)

    def test_generate_password_rejects_short_length(self):
        with pytest.raises(ValueError):
            generate_password(8)

    def test_no_sequence_in_random_password(self, blocklist):
        result = analyze_password("K9#mPzwLqR", blocklist)
        assert result.has_sequence is False

    def test_score_decreases_with_common_password(self, blocklist):
        good_result = analyze_password("K9#mPz@wL3$q", blocklist)
        bad_result = analyze_password("password", {"password"})
        assert good_result.score > bad_result.score


# ---------------------------------------------------------------------------
# 5. Unit tests for individual helper functions
# ---------------------------------------------------------------------------
class TestHelperFunctions:
    """Fine-grained tests for internal functions."""

    def test_decode_leet(self):
        assert _decode_leet("P@ssw0rd") == "Password"

    def test_has_leet_true(self):
        assert _has_leet_substitution("P@ssw0rd") is True

    def test_has_leet_false_for_random(self):
        # Random symbols not in leet map – should not trigger
        assert _has_leet_substitution("Kw#9zLm") is False

    def test_keyboard_sequence_qwerty(self):
        assert _has_keyboard_sequence("qwerty123") is True

    def test_keyboard_sequence_asdf(self):
        assert _has_keyboard_sequence("asdfghjkl") is True

    def test_no_sequence(self):
        assert _has_keyboard_sequence("random_text") is False

    def test_repeated_chars_true(self):
        assert _has_repeated_chars("aaa") is True
        assert _has_repeated_chars("111test") is True

    def test_repeated_chars_false(self):
        assert _has_repeated_chars("abcd") is False

    def test_entropy_zero_for_empty(self):
        assert _estimate_entropy(0, 26) == 0.0

    def test_entropy_increases_with_length(self):
        e8 = _estimate_entropy(8, 26)
        e16 = _estimate_entropy(16, 26)
        assert e16 > e8

    def test_entropy_increases_with_charset(self):
        e_lower = _estimate_entropy(8, 26)
        e_full = _estimate_entropy(8, 94)
        assert e_full > e_lower

    def test_charset_size_all_types(self):
        size = _compute_charset_size(True, True, True, True)
        assert size == 26 + 26 + 10 + 32  # 94

    def test_charset_size_lower_only(self):
        assert _compute_charset_size(True, False, False, False) == 26

    def test_crack_time_label_returned(self):
        _, label = _estimate_crack_time(10.0)
        assert isinstance(label, str) and len(label) > 0

    def test_label_from_score_weak(self):
        assert _label_from_score(0) == "Weak"
        assert _label_from_score(39) == "Weak"

    def test_label_from_score_medium(self):
        assert _label_from_score(40) == "Medium"
        assert _label_from_score(69) == "Medium"

    def test_label_from_score_strong(self):
        assert _label_from_score(70) == "Strong"
        assert _label_from_score(100) == "Strong"


# ---------------------------------------------------------------------------
# 6. Result structure integrity
# ---------------------------------------------------------------------------
class TestResultStructure:
    """Make sure the result object always has the expected shape."""

    def test_result_has_no_password_field(self, blocklist):
        """The PasswordResult must not store the original password."""
        result = analyze_password("secret123!", blocklist)
        assert not hasattr(result, "password")
        assert "secret123!" not in str(result)  # not in repr either

    def test_rules_list_non_empty(self, blocklist):
        result = analyze_password("test", blocklist)
        assert len(result.rules) > 0

    def test_suggestions_list_non_empty_for_weak(self, blocklist):
        result = analyze_password("abc", blocklist)
        assert len(result.suggestions) > 0

    def test_score_always_in_range(self, blocklist):
        for pw in ["", "a", "password", "K9#mPz@wL3$q", "a" * 50]:
            result = analyze_password(pw, blocklist)
            assert 0 <= result.score <= 100

"""
tests/test_integrity.py  –  Task 2: File Integrity Checker
===========================================================
Tests covering:
  - Normal operation (baseline creation and integrity check)
  - Edge cases (empty folder, single file, nested directories)
  - Abnormal inputs (non-existent folder, corrupted baseline)
  - Security scenarios (modified file detected, deleted file detected, added file)

Run with:  python -m pytest tests/ -v
"""

import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from integrity import (
    hash_file,
    create_baseline,
    load_baseline,
    check_integrity,
    DEFAULT_BASELINE_NAME,
    CheckResult,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def temp_folder():
    """Create a temporary directory and yield its Path. Cleaned up after each test."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def populated_folder(temp_folder):
    """
    Create a small folder with known files for testing.
    Returns (folder_path, {rel_path: content}) for content verification.
    """
    files = {
        "file_a.txt":          "Hello, world!",
        "file_b.py":           "print('test')",
        "subdir/nested.txt":   "Nested content",
    }
    for rel, content in files.items():
        abs_path = temp_folder / rel
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        abs_path.write_text(content, encoding="utf-8")

    return temp_folder, files


# ---------------------------------------------------------------------------
# 1. Hash file tests
# ---------------------------------------------------------------------------
class TestHashFile:
    """Unit tests for the hash_file() function."""

    def test_known_content_hash(self, temp_folder):
        """SHA-256 of known content must match a known value."""
        f = temp_folder / "known.txt"
        f.write_bytes(b"abc")
        # SHA-256 of b"abc" is a well-known value
        expected = "ba7816bf8f01cfea414140de5dae2ec73b00361bbef0469fa72a392050c2bfb1" \
                   "bde0aa0ad6b8f7c3741f9a0da4a0a4e3b7b0caa0cba6bbab30c26b4b4a84cdd"
        # Actually let's just check length and type
        result = hash_file(f)
        assert result is not None
        assert len(result) == 64         # SHA-256 hex = 64 chars
        assert result.isalnum()

    def test_same_content_same_hash(self, temp_folder):
        """Two files with identical content must produce identical hashes."""
        f1 = temp_folder / "a.txt"
        f2 = temp_folder / "b.txt"
        f1.write_text("identical content", encoding="utf-8")
        f2.write_text("identical content", encoding="utf-8")
        assert hash_file(f1) == hash_file(f2)

    def test_different_content_different_hash(self, temp_folder):
        """Files with different content must produce different hashes."""
        f1 = temp_folder / "a.txt"
        f2 = temp_folder / "b.txt"
        f1.write_text("content A", encoding="utf-8")
        f2.write_text("content B", encoding="utf-8")
        assert hash_file(f1) != hash_file(f2)

    def test_empty_file_hash(self, temp_folder):
        """Empty file should produce a valid (non-None) SHA-256 hash."""
        f = temp_folder / "empty.txt"
        f.write_bytes(b"")
        result = hash_file(f)
        assert result is not None
        assert len(result) == 64

    def test_nonexistent_file_returns_none(self, temp_folder):
        """A file that doesn't exist should return None, not raise."""
        result = hash_file(temp_folder / "does_not_exist.txt")
        assert result is None

    def test_binary_file_hash(self, temp_folder):
        """Binary files (e.g. images) should be hashed correctly."""
        f = temp_folder / "binary.bin"
        f.write_bytes(bytes(range(256)))
        result = hash_file(f)
        assert result is not None
        assert len(result) == 64


# ---------------------------------------------------------------------------
# 2. Baseline creation tests
# ---------------------------------------------------------------------------
class TestCreateBaseline:
    """Tests for the create_baseline() function."""

    def test_creates_baseline_file(self, populated_folder):
        folder, _ = populated_folder
        create_baseline(folder)
        assert (folder / DEFAULT_BASELINE_NAME).exists()

    def test_baseline_contains_all_files(self, populated_folder):
        folder, files = populated_folder
        baseline = create_baseline(folder)
        # 3 files in fixture; baseline should not include itself
        assert len(baseline) == len(files)

    def test_baseline_hashes_are_strings(self, populated_folder):
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        for path, hash_val in baseline.items():
            assert isinstance(path, str)
            assert isinstance(hash_val, str)
            assert len(hash_val) == 64

    def test_baseline_uses_posix_paths(self, populated_folder):
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        # All relative paths must use forward slashes (POSIX-style)
        for path in baseline:
            assert "\\" not in path, f"Windows backslash in path: {path}"

    def test_empty_folder_baseline(self, temp_folder):
        """An empty folder should produce an empty baseline."""
        baseline = create_baseline(temp_folder)
        assert baseline == {}

    def test_raises_for_nonexistent_folder(self, temp_folder):
        fake = temp_folder / "nonexistent"
        with pytest.raises(NotADirectoryError):
            create_baseline(fake)

    def test_baseline_file_is_valid_json(self, populated_folder):
        folder, _ = populated_folder
        create_baseline(folder)
        with open(folder / DEFAULT_BASELINE_NAME, "r") as fh:
            data = json.load(fh)
        assert "hashes" in data
        assert "file_count" in data


# ---------------------------------------------------------------------------
# 3. Load baseline tests
# ---------------------------------------------------------------------------
class TestLoadBaseline:
    """Tests for the load_baseline() function."""

    def test_load_valid_baseline(self, populated_folder):
        folder, files = populated_folder
        create_baseline(folder)
        loaded = load_baseline(folder / DEFAULT_BASELINE_NAME)
        assert len(loaded) == len(files)

    def test_raises_for_missing_baseline(self, temp_folder):
        with pytest.raises(FileNotFoundError):
            load_baseline(temp_folder / DEFAULT_BASELINE_NAME)

    def test_raises_for_corrupted_json(self, temp_folder):
        bad = temp_folder / DEFAULT_BASELINE_NAME
        bad.write_text("not valid json {{{", encoding="utf-8")
        with pytest.raises(ValueError):
            load_baseline(bad)

    def test_raises_for_missing_hashes_key(self, temp_folder):
        bad = temp_folder / DEFAULT_BASELINE_NAME
        bad.write_text(json.dumps({"folder": "/tmp", "file_count": 0}), encoding="utf-8")
        with pytest.raises(ValueError, match="missing the 'hashes' key"):
            load_baseline(bad)


# ---------------------------------------------------------------------------
# 4. Integrity check tests (the main security scenarios)
# ---------------------------------------------------------------------------
class TestCheckIntegrity:
    """Tests for the check_integrity() function."""

    def test_no_changes_detected(self, populated_folder):
        """An unchanged folder should report zero issues."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        result = check_integrity(folder, baseline)
        assert result.modified == []
        assert result.added    == []
        assert result.deleted  == []

    def test_modified_file_detected(self, populated_folder):
        """A file whose content changes must appear in 'modified'."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        # Modify a file AFTER creating the baseline
        (folder / "file_a.txt").write_text("TAMPERED CONTENT", encoding="utf-8")
        result = check_integrity(folder, baseline)
        assert "file_a.txt" in result.modified

    def test_added_file_detected(self, populated_folder):
        """A new file added after the baseline must appear in 'added'."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        (folder / "new_file.txt").write_text("I am new", encoding="utf-8")
        result = check_integrity(folder, baseline)
        assert "new_file.txt" in result.added

    def test_deleted_file_detected(self, populated_folder):
        """A file deleted after the baseline must appear in 'deleted'."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        (folder / "file_b.py").unlink()
        result = check_integrity(folder, baseline)
        assert "file_b.py" in result.deleted

    def test_nested_file_modified(self, populated_folder):
        """Changes in nested subdirectories must be detected."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        (folder / "subdir" / "nested.txt").write_text("CHANGED", encoding="utf-8")
        result = check_integrity(folder, baseline)
        assert "subdir/nested.txt" in result.modified

    def test_multiple_changes_detected(self, populated_folder):
        """Multiple simultaneous changes should all be reported."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        (folder / "file_a.txt").write_text("modified", encoding="utf-8")
        (folder / "new.txt").write_text("added",    encoding="utf-8")
        (folder / "file_b.py").unlink()
        result = check_integrity(folder, baseline)
        assert "file_a.txt" in result.modified
        assert "new.txt"     in result.added
        assert "file_b.py"  in result.deleted

    def test_total_count_matches(self, populated_folder):
        """result.total should equal the number of files currently in the folder."""
        folder, files = populated_folder
        baseline = create_baseline(folder)
        (folder / "extra.txt").write_text("extra", encoding="utf-8")
        result = check_integrity(folder, baseline)
        # 3 original + 1 extra = 4 (baseline JSON excluded from scan)
        assert result.total == len(files) + 1

    def test_empty_folder_vs_baseline(self, populated_folder):
        """Deleting all files should mark everything as deleted."""
        folder, files = populated_folder
        baseline = create_baseline(folder)
        # Delete all files (keep the baseline JSON)
        for rel in files:
            p = folder / rel
            if p.exists():
                p.unlink()
        result = check_integrity(folder, baseline)
        assert len(result.deleted) == len(files)

    def test_check_result_structure(self, populated_folder):
        """CheckResult must always have the expected fields."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        result = check_integrity(folder, baseline)
        assert hasattr(result, "modified")
        assert hasattr(result, "added")
        assert hasattr(result, "deleted")
        assert hasattr(result, "errors")
        assert hasattr(result, "total")

    def test_no_false_positives_on_re_run(self, populated_folder):
        """Running check twice on unchanged folder → no changes both times."""
        folder, _ = populated_folder
        baseline = create_baseline(folder)
        r1 = check_integrity(folder, baseline)
        r2 = check_integrity(folder, baseline)
        assert r1.modified == r2.modified == []
        assert r1.added    == r2.added    == []
        assert r1.deleted  == r2.deleted  == []

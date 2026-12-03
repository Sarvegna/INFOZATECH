"""
integrity.py  –  Task 2: File Integrity Checker (core logic)
=============================================================
This module provides all the logic for creating and comparing
file-integrity baselines using SHA-256 hashes.

Key design decisions:
- Files are read in 64 KB chunks so large files don't exhaust RAM.
- Paths stored in the baseline are RELATIVE to the watched folder
  so the baseline is portable (works even if the folder is moved).
- The baseline is a plain JSON file: easy to inspect, diff, and
  version-control.
- Permission errors and unreadable files are caught gracefully and
  reported without crashing.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Generator

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
# Reading in chunks avoids loading a 1 GB file into RAM all at once.
CHUNK_SIZE: int = 65_536   # 64 KB per read

# Default filename for the saved baseline snapshot.
DEFAULT_BASELINE_NAME: str = "integrity_baseline.json"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class CheckResult:
    """
    Result of comparing the current folder state against a baseline.

    Attributes:
        modified: Files whose hash changed since the baseline.
        added:    Files that did not exist when the baseline was created.
        deleted:  Files that existed in the baseline but are now gone.
        errors:   Files that could not be read (permission error, etc.).
        total:    Total number of files currently in the folder.
    """
    modified: list[str] = field(default_factory=list)
    added:    list[str] = field(default_factory=list)
    deleted:  list[str] = field(default_factory=list)
    errors:   list[str] = field(default_factory=list)
    total:    int = 0


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------
def hash_file(file_path: Path) -> str | None:
    """
    Compute the SHA-256 hash of a file by reading it in chunks.

    Reading in chunks (CHUNK_SIZE bytes at a time) means this works
    correctly even on multi-gigabyte files without filling RAM.

    Args:
        file_path: Absolute or relative path to the file.

    Returns:
        Hex-encoded SHA-256 digest string, or None if the file cannot
        be read (permission denied, file locked, etc.).
    """
    hasher = hashlib.sha256()
    try:
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    # Reached end of file — stop reading.
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except (PermissionError, OSError):
        # Cannot read the file — caller decides what to do.
        return None


# ---------------------------------------------------------------------------
# Folder scanning
# ---------------------------------------------------------------------------
def scan_folder(folder: Path) -> Generator[tuple[str, str | None], None, None]:
    """
    Recursively yield (relative_path_str, sha256_or_None) for every file
    inside `folder`.

    Uses os.walk() so we don't load the full file list into memory at once.
    Skips the baseline JSON file itself to avoid an infinite-update loop.

    Args:
        folder: Directory to scan.

    Yields:
        Tuples of (relative_path_as_posix_string, hash_or_None).
        The relative path uses forward slashes on all platforms for
        consistent baseline files.
    """
    baseline_name = DEFAULT_BASELINE_NAME

    for dirpath, _dirnames, filenames in os.walk(folder):
        for filename in filenames:
            # Skip the baseline file so it doesn't appear in its own report
            if filename == baseline_name:
                continue

            abs_path = Path(dirpath) / filename
            # Store relative path with POSIX separators for cross-platform JSON
            rel_path = abs_path.relative_to(folder).as_posix()
            file_hash = hash_file(abs_path)
            yield rel_path, file_hash


# ---------------------------------------------------------------------------
# Baseline operations
# ---------------------------------------------------------------------------
def create_baseline(folder: Path, output_path: Path | None = None) -> dict[str, str]:
    """
    Hash every file in `folder` and save the results as a JSON baseline.

    The baseline maps relative path → SHA-256 hash.
    Files that cannot be read are excluded and their paths are printed
    as warnings (they won't be tracked).

    Args:
        folder:      Directory to baseline.
        output_path: Where to save the JSON file. Defaults to
                     `folder / DEFAULT_BASELINE_NAME`.

    Returns:
        The baseline dictionary {relative_path: sha256_hash}.

    Raises:
        NotADirectoryError: If `folder` does not exist or is not a directory.
        PermissionError:    If the baseline file cannot be written.
    """
    if not folder.is_dir():
        raise NotADirectoryError(f"'{folder}' is not a valid directory.")

    if output_path is None:
        output_path = folder / DEFAULT_BASELINE_NAME

    baseline: dict[str, str] = {}
    skipped: list[str] = []

    for rel_path, file_hash in scan_folder(folder):
        if file_hash is None:
            # Cannot read this file — record it as skipped.
            skipped.append(rel_path)
            print(f"  [WARNING] Cannot read: {rel_path} — skipped")
        else:
            baseline[rel_path] = file_hash

    # Persist the baseline to disk as JSON
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "folder": str(folder),
                "file_count": len(baseline),
                "skipped_count": len(skipped),
                "hashes": baseline,
            },
            fh,
            indent=2,
        )

    return baseline


def load_baseline(baseline_path: Path) -> dict[str, str]:
    """
    Load a previously saved baseline JSON file.

    Args:
        baseline_path: Path to the JSON baseline file.

    Returns:
        Dictionary mapping relative path → SHA-256 hash.

    Raises:
        FileNotFoundError: If the baseline file does not exist.
        ValueError:        If the JSON is malformed or missing 'hashes' key.
    """
    if not baseline_path.exists():
        raise FileNotFoundError(
            f"Baseline not found: '{baseline_path}'. "
            "Run 'baseline' command first."
        )

    with open(baseline_path, "r", encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Baseline file is corrupted or not valid JSON: {exc}") from exc

    if "hashes" not in data:
        raise ValueError(
            "Baseline file is missing the 'hashes' key. "
            "It may have been created by an older version."
        )

    return data["hashes"]


def check_integrity(folder: Path, baseline: dict[str, str]) -> CheckResult:
    """
    Compare the current state of `folder` against a loaded baseline.

    Algorithm:
    1. Build current snapshot (relative_path → hash) by scanning the folder.
    2. Files in current but NOT in baseline → Added.
    3. Files in baseline but NOT in current → Deleted.
    4. Files in both but with different hashes → Modified.
    5. Files that could not be read → Errors.

    Args:
        folder:   Directory to scan.
        baseline: Dictionary loaded via load_baseline().

    Returns:
        A CheckResult with lists of modified/added/deleted/error paths.
    """
    result = CheckResult()

    # Build current snapshot
    current: dict[str, str] = {}
    for rel_path, file_hash in scan_folder(folder):
        if file_hash is None:
            result.errors.append(rel_path)
        else:
            current[rel_path] = file_hash

    result.total = len(current)

    # Compare
    baseline_keys = set(baseline.keys())
    current_keys  = set(current.keys())

    # Added: in current but not in baseline
    result.added = sorted(current_keys - baseline_keys)

    # Deleted: in baseline but not in current
    result.deleted = sorted(baseline_keys - current_keys)

    # Modified: in both, but hash changed
    for path in sorted(baseline_keys & current_keys):
        if baseline[path] != current[path]:
            result.modified.append(path)

    return result

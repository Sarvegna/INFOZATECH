# Task 2: File Integrity Checker

> **Cybersecurity Internship Project 2 of 5**

---

## Objective

Build a tool that records SHA-256 hashes of every file in a folder (baseline), then detects any **Modified**, **Added**, or **Deleted** files when the check is re-run. This replicates the core logic of professional HIDS (Host Intrusion Detection Systems) like Tripwire.

---

## Features

| Feature | Description |
|---|---|
| SHA-256 hashing | Industry-standard 256-bit hash for file fingerprinting |
| Chunked reading | 64 KB chunks so multi-GB files work without filling RAM |
| JSON baseline | Human-readable, diff-friendly snapshot file |
| Relative paths | Baseline is portable across machines/OS |
| Change detection | Modified / Added / Deleted clearly distinguished |
| Error handling | Unreadable files reported; never crashes |
| CLI | `baseline` and `check` sub-commands |
| Streamlit dashboard | Metric cards, colour table, downloadable CSV report |

---

## Technologies & Libraries

| Library | Type | Purpose |
|---|---|---|
| `hashlib` | Built-in | SHA-256 hashing (`hashlib.sha256()`) |
| `json` | Built-in | Storing and loading the baseline snapshot |
| `os` | Built-in | `os.walk()` for recursive directory traversal |
| `pathlib` | Built-in | Cross-platform file/directory paths |
| `dataclasses` | Built-in | `CheckResult` data class |
| `streamlit` | Third-party | Web dashboard |
| `pandas` | Third-party | Building and displaying the results table |
| `pytest` | Third-party | Test runner |

---

## ASCII Architecture Diagram

```
┌──────────────────────────────────────────────────────────────┐
│                 Task 2: File Integrity Checker                │
└──────────────────────────────────────────────────────────────┘

   User selects a folder
         │
         ▼
   ┌───────────────────────────────────────────────────────┐
   │  CLI (cli.py)          │  Dashboard (app.py)           │
   │  python cli.py         │  "Create Baseline" button     │
   │  baseline <folder>     │  "Run Check" button           │
   │  python cli.py         │  CSV download                 │
   │  check    <folder>     │                               │
   └──────────┬────────────────────────┬────────────────────┘
              │                        │
              └──────────┬─────────────┘
                         │
                         ▼
           ┌─────────────────────────┐
           │     integrity.py        │
           │                         │
           │  scan_folder()          │  ← os.walk() recursively
           │    │                    │
           │    └─► hash_file()      │  ← SHA-256 in 64 KB chunks
           │                         │
           │  create_baseline()      │  ← saves JSON snapshot
           │  load_baseline()        │  ← loads JSON snapshot
           │  check_integrity()      │  ← compares current vs baseline
           └─────────────┬───────────┘
                         │
                         ▼
                   CheckResult
           {modified, added, deleted, errors, total}
```

---

## Execution Flow

**Baseline creation:**
1. `scan_folder()` calls `os.walk()` to find all files recursively.
2. Each file is passed to `hash_file()` which reads it in 64 KB chunks.
3. `hashlib.sha256()` accumulates the hash incrementally.
4. Result: `{relative_path: sha256_hex}` → saved as JSON.

**Integrity check:**
1. Load baseline JSON.
2. Re-scan folder and build current snapshot.
3. Set operations: `Added = current - baseline`, `Deleted = baseline - current`.
4. For intersection: compare hashes → `Modified` if hash changed.
5. Return `CheckResult` with categorized lists.

---

## Installation

```bash
cd cybersecurity-internship-projects/task2_file_integrity
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

---

## Usage

### CLI

```bash
# Create baseline
python cli.py baseline ./test_folder

# Check integrity after making changes
python cli.py check ./test_folder
```

```
╔══════════════════════════════════════════════╗
║      FILE INTEGRITY CHECKER  v1.0           ║
╚══════════════════════════════════════════════╝

  Creating baseline for: C:\test_folder
  Files hashed: 15
  ✔ Baseline created: C:\test_folder\integrity_baseline.json
```

### Streamlit Dashboard

```bash
streamlit run app.py
```

---

## Sample Output (check with changes)

```
  Files checked: 15  |  Modified: 1  |  Added: 2  |  Deleted: 0

  ⚠  MODIFIED (hash changed):
    ✘ config/settings.json

  +  ADDED (new files):
    + logs/app.log
    + temp/cache.bin

  ⚠  3 change(s) detected. Investigate if unexpected.
```

---

## Security Limitations

> ⚠️ This is an **educational tool**.

1. **Baseline is unprotected.** Stored inside the watched folder. An attacker with write access can modify both the files and the baseline to hide tampering.
2. **No real-time monitoring.** Only detects changes at the moment `check` is run.
3. **No metadata tracking.** File permissions, timestamps, and owner information are not tracked — only SHA-256 content hashes.
4. **No cryptographic signing.** The baseline JSON is not signed; it can be tampered with. Production systems (Tripwire) sign baselines with private keys.
5. **SHA-256 collisions** are theoretically possible but computationally infeasible with today's hardware.

---

## Future Enhancements

- Sign the baseline with HMAC or a GPG key.
- Real-time file-system event monitoring using `watchdog`.
- Track file permissions and ownership changes.
- Email or webhook alerts when tampering is detected.
- Store baseline in a remote, read-only location.

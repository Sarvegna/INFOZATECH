# Task 1: Password Strength Checker

> **Cybersecurity Internship Project 1 of 5**

---

## Objective

Build a tool that analyzes the strength of a password by checking its length, character variety, entropy, common-password blocklist membership, and predictable patterns. The tool provides a strength score (0–100), a rating (Weak / Medium / Strong), an estimated crack time, and actionable suggestions — all without ever storing the password.

---

## Features

| Feature | Description |
|---|---|
| Character analysis | Checks for lowercase, uppercase, digits, and symbols |
| Entropy estimation | Calculates theoretical entropy in bits: H = L × log₂(N) |
| Crack-time estimates | Online (100/sec), fast hash (10 billion/sec), and slow hash (10,000/sec); all labelled estimates |
| Common-password blocklist | 150+ entries; also catches leet-speak variants (P@ssw0rd → password) |
| Pattern detection | Keyboard rows and walks, repeated characters and blocks, years/dates, and leetspeak substitutions |
| Strength score | 0–100 composite score with Weak / Medium / Strong label |
| Improvement suggestions | Specific, actionable tips based on detected weaknesses |
| Score explanation | Per-rule points and penalties in a dashboard breakdown panel |
| Password generation | Secure random password generated locally with Python `secrets` |
| Privacy-first design | Password is never stored, logged, or written to disk |
| CLI | Hidden input via `getpass`, coloured terminal output |
| Streamlit dashboard | Live meter, checklist, entropy details, score breakdown, and crack-time comparison |

---

## Technologies & Libraries

| Library | Type | Purpose |
|---|---|---|
| `math` | Built-in | `log2()` for entropy calculation |
| `re` | Built-in | Regex for repeated-character detection |
| `string` | Built-in | Character class constants (ascii_lowercase, punctuation, etc.) |
| `getpass` | Built-in | Hidden password input in the CLI |
| `pathlib` | Built-in | Cross-platform file paths |
| `streamlit` | Third-party | Web dashboard framework |
| `pytest` | Third-party | Test runner |

---

## ASCII Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                   Task 1: Password Checker                   │
└─────────────────────────────────────────────────────────────┘

   User Input (password string — NEVER stored)
         │
         ▼
   ┌─────────────┐    ┌──────────────────────────────────────┐
   │  CLI        │    │  Streamlit Dashboard  (app.py)        │
   │  (cli.py)   │    │  - Masked text input                  │
   │  getpass()  │    │  - Live rerun on each keystroke       │
   └──────┬──────┘    └──────────────┬───────────────────────┘
          │                          │
          └──────────┬───────────────┘
                     │
                     ▼
         ┌───────────────────────┐
         │   checker.py          │
         │   analyze_password()  │
         │                       │
         │  ┌─────────────────┐  │
         │  │ Character checks │  │  ← has_lower / upper / digit / symbol
         │  └─────────────────┘  │
         │  ┌─────────────────┐  │
         │  │ Blocklist check  │  │  ← common_passwords.txt (150+ entries)
         │  └─────────────────┘  │
         │  ┌─────────────────┐  │
         │  │ Pattern detect  │  │  ← leet, sequences, repeated chars
         │  └─────────────────┘  │
         │  ┌─────────────────┐  │
         │  │ Entropy & score │  │  ← H = L × log₂(N), 0-100 composite
         │  └─────────────────┘  │
         └───────────┬───────────┘
                     │
                     ▼
              PasswordResult
         (score, label, entropy,
          crack_time, suggestions,
          rules — NO password field)
```

---

## Execution Flow

1. User enters password (hidden input / masked widget).
2. `analyze_password()` runs all checks in sequence.
3. Character classes determine charset pool size N.
4. Entropy H = length × log₂(N) is computed.
5. Crack time is shown as average-search estimates for three attack-rate scenarios.
6. Leet-decoded form is compared against the blocklist.
7. Pattern detectors check for sequences and repeats.
8. Score is computed (+points for length/variety, −penalties for patterns).
9. Suggestions are generated from failed checks.
10. Result (no password field) is returned and displayed.

---

## Installation

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/cybersecurity-internship-projects.git
cd cybersecurity-internship-projects/task1_password_checker

# Create and activate a virtual environment (recommended)
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS/Linux

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

### Command-Line Interface

```bash
python cli.py
```

```
Password Strength Checker — Educational Tool
  Loaded 150 common passwords for blocklist check.

  Enter password to check (Ctrl+C to quit):
```

### Streamlit Dashboard

```bash
streamlit run app.py
```

Then open http://localhost:8501 in your browser.

---

## Sample Output (CLI)

```
╔══════════════════════════════════════════════╗
║      PASSWORD STRENGTH CHECKER  v1.0        ║
╚══════════════════════════════════════════════╝

  Strength:  [████████████████████░░░░░░░░░░] 68%
  Rating:    Medium

  Length:      10 characters
  Entropy:     65.5 bits  (theoretical upper bound)
  Charset:     94 possible characters
  Crack time: shown as an estimate for each of three attack scenarios.

  Rule Checklist:
  ✔  At least 8 characters
  ✔  At least 12 characters (recommended)
  ✔  Contains lowercase letters
  ✔  Contains uppercase letters
  ✔  Contains digits
  ✔  Contains symbols / special chars
  ✔  Not a common password
  ✘  No leet-substitution pattern
  ✔  No keyboard/numeric sequence
  ✔  No repeated characters

  Improvement Suggestions:
    ⚠️  Leet substitutions (@ for a, 0 for o) are tried automatically...
```

---

## Screenshots

> Place screenshots in `docs/screenshots/` and embed them here.

```
docs/screenshots/
  cli_output.png          ← Terminal output showing strength report
  dashboard_weak.png      ← Dashboard with a weak password
  dashboard_strong.png    ← Dashboard with a strong password
  dashboard_sidebar.png   ← Sidebar with security limitations
```

---

## Test Cases & Results

| Test Category | Description | Expected Result |
|---|---|---|
| Normal | 16-char complex password | Strong, score ≥ 70 |
| Normal | "Hello2024!" | Medium range |
| Normal | "abc" | Weak, score < 40 |
| Edge | Empty string | score = 0, entropy = 0 |
| Edge | 100-char password | Strong |
| Edge | Unicode characters | No crash |
| Security | "password" in blocklist | is_common = True |
| Security | "P@ssw0rd" leet decode | is_common = True |
| Security | "qwerty123" | has_sequence = True |
| Security | "aaabbb" | has_repeated_chars = True |

Run tests: `python -m pytest tests/ -v`

---

## Security Limitations

> ⚠️ This is an **educational tool**. It has the following limitations:

1. **Entropy is theoretical** — it assumes random character selection. Human-chosen passwords have far less real entropy because of predictable patterns.
2. **Crack time is an estimate** — the dashboard compares average exhaustive-search time at online (100/sec), fast-hash (10 billion/sec), and slow-hash (10,000/sec) rates. Dictionary attacks and real hash configurations can differ substantially.
3. **Blocklist is small** — only 150 entries. Real systems should check against HaveIBeenPwned's 500M+ breached passwords.
4. **No dictionary-attack simulation** — attackers use dictionaries and rule engines (Hashcat rules) which are orders of magnitude faster than pure brute force.
5. **No context checking** — does not know if the password contains your name, birthday, or username.
6. **Local-only** — no network calls; cannot check real-world breach databases.

---

## Future Enhancements

- Integrate with the HaveIBeenPwned k-anonymity API for real breach checking.
- Add zxcvbn-style pattern scoring for even more realistic entropy.
- Support batch-checking a list of passwords from a file.
- Improve date and keyboard-pattern coverage with locale-specific formats.
- Visualize character distribution histogram in the dashboard.

## Current scoring and estimate details

The dashboard's **Why this score?** panel reports length and character-class points, the variety bonus, each detected-pattern penalty, and any score-limit adjustment. Pattern checks include keyboard walks, repeated blocks, years/dates, and leetspeak substitutions.

Crack-time comparison shows explicitly labelled average exhaustive-search estimates at 100 guesses/sec online, 10 billion guesses/sec for a fast hash, and 10,000 guesses/sec for a slow hash such as bcrypt. Estimates use half the theoretical keyspace and do not model dictionary attacks, rate limits, or a particular password hash configuration.

**Generate strong password** creates a 20-character password locally with Python's `secrets` module and places it in the masked input. Select **Show password while editing** to view or copy it. The app does not log or write entered or generated passwords to disk.

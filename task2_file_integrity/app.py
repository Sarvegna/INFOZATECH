"""Task 2: File Integrity Checker dashboard."""
import html
import json
from datetime import datetime
from pathlib import Path

import streamlit as st

from integrity import DEFAULT_BASELINE_NAME, check_integrity, create_baseline, load_baseline
from report import build_report, to_csv, to_html
from theme import ADDED, CREAM, DELETED, MODIFIED, UNCHANGED, UNREADABLE, icon_svg, inject_theme

st.set_page_config(page_title="File Integrity Checker", layout="wide", initial_sidebar_state="collapsed")
inject_theme()
st.markdown('<header class="hero"><h1 class="hero-title">File Integrity Checker</h1><span class="title-rule"></span><p class="hero-subtitle">Create SHA-256 baselines and spot changes across your files.</p></header>', unsafe_allow_html=True)

with st.container(key="folder_panel"):
    st.markdown('<div class="section-label">Target folder</div>', unsafe_allow_html=True)
    folder_input = st.text_input("Folder path", placeholder="Enter the absolute path to a folder", label_visibility="collapsed")
    left, right = st.columns(2, gap="medium")
    create_btn = left.button("Create Baseline", key="create_baseline", use_container_width=True)
    check_btn = right.button("Run Check", key="run_check", use_container_width=True)

def folder_or_message(value):
    if not value.strip():
        st.warning("Please enter a folder path first."); return None
    path = Path(value.strip())
    try:
        if not path.exists(): st.error("Folder not found. Check the path and try again."); return None
        if not path.is_dir(): st.error("That path is not a folder."); return None
        return path.resolve()
    except PermissionError:
        st.error("Permission denied while accessing that folder."); return None

def badge(status, color):
    symbols = {"Added":"＋", "Modified":"!", "Deleted":"×", "Unchanged":"✓", "Unreadable":"!"}
    return f'<span class="status-badge" style="color:{color}"><b>{symbols[status]}</b> {status}</span>'

def display_time(value):
    """Format an ISO timestamp in local time for display."""
    if not value:
        return "—"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone()
    return parsed.strftime("%d %b %Y, %H:%M:%S").lstrip("0")

if create_btn:
    folder = folder_or_message(folder_input)
    if folder:
        try:
            baseline = create_baseline(folder)
            st.success(f"Baseline created with {len(baseline):,} files.")
            if not baseline: st.info("This folder is empty. The baseline contains no files.")
        except PermissionError: st.error("Permission denied while creating the baseline.")
        except OSError as exc: st.error(f"Could not create the baseline: {exc}")

if check_btn:
    folder = folder_or_message(folder_input)
    if folder:
        baseline_path = folder / DEFAULT_BASELINE_NAME
        try:
            baseline = load_baseline(baseline_path)
            baseline_time = datetime.fromtimestamp(baseline_path.stat().st_mtime).astimezone()
            check_time = datetime.now().astimezone()
            result = check_integrity(folder, baseline)
            report = build_report(result, folder, baseline_time, check_time)
            outdir = Path(__file__).parent / "reports"
            outdir.mkdir(exist_ok=True)
            stamp = check_time.strftime("%Y%m%d_%H%M%S")
            report_path = outdir / f"integrity_report_{stamp}.json"
            report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        except FileNotFoundError:
            st.error("No baseline exists for this folder yet. Create a baseline first.")
            report = None
        except PermissionError:
            st.error("Permission denied while reading the baseline or scanning the folder.")
            report = None
        except (ValueError, OSError) as exc:
            st.error(f"Could not complete the check: {exc}")
            report = None
        if report:
            counts = report["counts"]
            deleted = counts["deleted"] > 0
            changed = any(counts[k] for k in ("modified", "added", "deleted", "unreadable"))
            color = DELETED if deleted else MODIFIED if changed else ADDED
            verdict = "Changes detected" if changed else "Integrity verified - no changes detected"
            with st.container(key="results_panel"):
                st.markdown(f'<div class="verdict" style="--verdict:{color}"><span>{"×" if deleted else "!" if changed else "✓"}</span><strong>{verdict}</strong></div>', unsafe_allow_html=True)
                st.markdown(f'<div class="scan-details">Folder <b>{html.escape(report["folder"])}</b><span>Baseline {html.escape(display_time(report["baseline_created_time"]))}</span><span>Checked {html.escape(display_time(report["check_time"]))}</span></div>', unsafe_allow_html=True)
                cards = [("Total",counts["total"],CREAM,"total"),("Modified",counts["modified"],MODIFIED,"modified"),("Added",counts["added"],ADDED,"added"),("Deleted",counts["deleted"],DELETED,"deleted"),("Unchanged",counts["unchanged"],UNCHANGED,"unchanged"),("Unreadable",counts["unreadable"],UNREADABLE,"unreadable")]
                markup = ''.join(f'<div class="summary-card"><span style="color:{c}">{icon_svg(icon,color=c)}</span><span class="summary-value" style="color:{c}">{n:,}</span><span class="summary-label">{label.upper()}</span></div>' for label,n,c,icon in cards)
                st.markdown(f'<div class="summary-grid">{markup}</div>', unsafe_allow_html=True)
                entries = [(x["status"],x["path"],x.get("old_hash"),x.get("new_hash"),"") for x in report["changed_files"]]
                entries += [("Unreadable",x["path"],None,None,x["reason"]) for x in report["unreadable_files"]]
                cmap = {"Added":ADDED,"Modified":MODIFIED,"Deleted":DELETED,"Unreadable":UNREADABLE}
                if entries:
                    row_markup = '<div class="results-table-scroll"><table class="results-table"><thead><tr><th>Status</th><th>File</th><th>Old hash</th><th>New hash / reason</th></tr></thead><tbody>'
                    for status,path,old,new,reason in entries:
                        oldtext = html.escape(old[:12] + ("…" if len(old) > 12 else "")) if old else "—"
                        newtext = html.escape(new[:12] + ("…" if len(new) > 12 else "")) if new else html.escape(reason or "—")
                        row_markup += f'<tr><td>{badge(status,cmap[status])}</td><td class="result-file">{html.escape(path)}</td><td><code title="{html.escape(old or "", quote=True)}">{oldtext}</code></td><td><code title="{html.escape(new or reason, quote=True)}">{newtext}</code></td></tr>'
                    row_markup += '</tbody></table></div>'
                    st.markdown(row_markup, unsafe_allow_html=True)
                else:
                    st.markdown(f'<div class="match-message">All {counts["total"]} files match the baseline.</div>', unsafe_allow_html=True)
                st.markdown('<div class="results-actions-spacer"></div>', unsafe_allow_html=True)
                b1,b2,b3 = st.columns(3)
                payload = json.dumps(report, indent=2, ensure_ascii=False)
                b1.download_button("Download JSON", payload, "integrity_report.json", "application/json", use_container_width=True)
                b2.download_button("Download CSV", to_csv(report), "integrity_report.csv", "text/csv", use_container_width=True)
                b3.download_button("Download HTML", to_html(report), "integrity_report.html", "text/html", use_container_width=True)
                st.markdown(f'<div class="saved-report" title="{html.escape(str(report_path), quote=True)}">{html.escape(report_path.name)}</div>', unsafe_allow_html=True)

st.markdown(f'''<div class="facts-row">
<div class="fact">{icon_svg("hash",size=24)}<span class="fact-label">SHA-256 hashing</span><span class="fact-detail">Content fingerprints for every file</span></div>
<div class="fact">{icon_svg("snapshot",size=24)}<span class="fact-label">Baseline snapshot</span><span class="fact-detail">A trusted point of comparison</span></div>
<div class="fact">{icon_svg("detect",size=24)}<span class="fact-label">Change detection</span><span class="fact-detail">Modified, added, and deleted files</span></div>
<div class="fact">{icon_svg("report",size=24)}<span class="fact-label">JSON report</span><span class="fact-detail">Full scan details, ready to download</span></div></div>''', unsafe_allow_html=True)
with st.expander("How it works", expanded=False):
    st.markdown("""1. Enter the path to a folder.
2. Click **Create Baseline** to record SHA-256 hashes of all files.
3. After making changes, click **Run Check** to detect modifications.""")
with st.expander("Security Limitations", expanded=False):
    st.markdown("""- **The baseline file itself is not protected.** An attacker with
  write access to the folder can modify the baseline JSON to hide changes.
- **No real-time monitoring.** This tool only checks when you run it.
- **SHA-256 collisions** are theoretically possible but astronomically
  unlikely in practice.
- Timestamps and file permissions are **not** tracked — only content hashes.
- Storing the baseline *inside* the watched folder is convenient but
  reduces security. Production tools store baselines on separate,
  immutable media.""")

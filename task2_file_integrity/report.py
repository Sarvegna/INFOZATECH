"""Report construction and export helpers for integrity checks."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from integrity import CheckResult, scan_folder


def build_report(result: CheckResult, folder: str | Path, baseline_time: Any, check_time: Any) -> dict:
    """Create a JSON-serializable report with full hashes and unreadable reasons."""
    folder_path = Path(folder)
    current = dict(scan_folder(folder_path))
    baseline: dict[str, str] = {}
    baseline_path = folder_path / "integrity_baseline.json"
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8")).get("hashes", {})
    except (OSError, ValueError, TypeError):
        pass
    changed = []
    for status, paths in (("Modified", result.modified), ("Added", result.added), ("Deleted", result.deleted)):
        for path in paths:
            changed.append({"status": status, "path": path,
                            "old_hash": baseline.get(path), "new_hash": current.get(path)})
    errors = [{"path": path, "reason": "File could not be read (permission denied or an I/O error)."}
              for path in result.errors]
    total = result.total + len(result.errors)
    unchanged = max(0, total - len(result.modified) - len(result.added) - len(result.deleted) - len(result.errors))
    return {
        "folder": str(folder_path), "check_time": _iso(check_time),
        "baseline_created_time": _iso(baseline_time),
        "counts": {"total": total, "unchanged": unchanged, "modified": len(result.modified),
                   "added": len(result.added), "deleted": len(result.deleted), "unreadable": len(result.errors)},
        "changed_files": changed, "unreadable_files": errors,
    }


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def to_csv(report: dict) -> str:
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=["status", "path", "old_hash", "new_hash"])
    writer.writeheader()
    writer.writerows(report["changed_files"])
    for item in report["unreadable_files"]:
        writer.writerow({"status": "Unreadable", "path": item["path"], "old_hash": None, "new_hash": None})
    return out.getvalue()


def to_html(report: dict) -> str:
    rows = "".join("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
        html.escape(str(row.get("status", ""))), html.escape(str(row.get("path", ""))),
        html.escape(str(row.get("old_hash") or "")), html.escape(str(row.get("new_hash") or "")))
        for row in report["changed_files"])
    for item in report["unreadable_files"]:
        rows += "<tr><td>Unreadable</td><td>{}</td><td></td><td>{}</td></tr>".format(
            html.escape(item["path"]), html.escape(item["reason"]))
    return """<!doctype html><html><head><meta charset="utf-8"><title>Integrity report</title>
<style>body{{font:16px system-ui;background:#14213D;color:#FFF4E0;margin:3rem}}table{{border-collapse:collapse;width:100%}}td,th{{padding:.7rem;border-bottom:1px solid #B8B2A7;text-align:left;overflow-wrap:anywhere}}h1{{color:#FF7F6B}}</style></head><body>
<h1>File integrity report</h1><p>Folder: {folder}</p><p>Checked: {check}</p><p>Baseline: {baseline}</p>
<h2>Counts</h2><pre>{counts}</pre><table><thead><tr><th>Status</th><th>Path</th><th>Old hash</th><th>New hash / reason</th></tr></thead><tbody>{rows}</tbody></table></body></html>""".format(
        folder=html.escape(report["folder"]), check=html.escape(str(report["check_time"])),
        baseline=html.escape(str(report["baseline_created_time"])),
        counts=html.escape(json.dumps(report["counts"], indent=2)), rows=rows)

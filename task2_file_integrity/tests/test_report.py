import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from integrity import CheckResult, create_baseline, check_integrity
from report import build_report, to_html


def scan(folder):
    baseline = create_baseline(folder)
    result = check_integrity(folder, baseline)
    return build_report(result, folder, "baseline-time", "check-time")


def test_clean_check(tmp_path):
    (tmp_path / "a.txt").write_text("same")
    report = scan(tmp_path)
    assert report["counts"]["unchanged"] == 1
    assert report["changed_files"] == []


def test_modified_file(tmp_path):
    (tmp_path / "a.txt").write_text("old")
    baseline = create_baseline(tmp_path)
    (tmp_path / "a.txt").write_text("new")
    report = build_report(check_integrity(tmp_path, baseline), tmp_path, None, None)
    entry = report["changed_files"][0]
    assert entry["status"] == "Modified" and entry["old_hash"] != entry["new_hash"]


def test_added_file(tmp_path):
    baseline = create_baseline(tmp_path)
    (tmp_path / "new.txt").write_text("new")
    report = build_report(check_integrity(tmp_path, baseline), tmp_path, None, None)
    assert report["changed_files"][0]["status"] == "Added"


def test_deleted_file(tmp_path):
    (tmp_path / "gone.txt").write_text("gone")
    baseline = create_baseline(tmp_path)
    (tmp_path / "gone.txt").unlink()
    report = build_report(check_integrity(tmp_path, baseline), tmp_path, None, None)
    assert report["changed_files"][0]["status"] == "Deleted"


def test_unreadable_file_is_reported(tmp_path, monkeypatch):
    result = CheckResult(errors=["locked.txt"], total=0)
    report = build_report(result, tmp_path, None, None)
    assert report["unreadable_files"][0]["path"] == "locked.txt"
    assert report["unreadable_files"][0]["reason"]


def test_html_escapes_file_names(tmp_path):
    report = scan(tmp_path)
    # Add a changed entry to ensure paths render in the table.
    report["changed_files"] = [{"status": "Added", "path": "<img src=x>", "old_hash": None, "new_hash": "abc"}]
    page = to_html(report)
    assert "&lt;img src=x&gt;" in page
    assert "<img src=x>" not in page

"""logxray tests: exposure detection, weak masking, custom policy, exit gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from logxray import audit_file, passes, render_json, render_text, scan_text  # noqa: E402


def test_clean_log():
    report = scan_text("INFO service started\nDEBUG cache warm\n")
    assert not report.findings
    assert any("not proof" in n for n in report.notes)


def test_phone_exposure():
    report = scan_text("INFO login user=13812345678\n")
    assert "LX001" in {f.rule for f in report.findings}
    assert report.exposures == 1


def test_email_exposure():
    report = scan_text("INFO profile a@example.com\n")
    assert "LX002" in {f.rule for f in report.findings}


def test_token_exposure_is_critical():
    report = scan_text("DEBUG auth token=tok_abcdefghijklmnop\n")
    assert "LX003" in {f.rule for f in report.findings}
    assert report.findings[0].severity == "critical"


def test_weak_mask():
    report = scan_text("INFO phone=1381234***\n")
    assert "LX004" in {f.rule for f in report.findings}


def test_custom_policy(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"patterns": {"token": "CUSTOM_[0-9]{6}"}}), encoding="utf-8")
    log = tmp_path / "app.log"
    log.write_text("INFO key=CUSTOM_123456\n", encoding="utf-8")
    report = audit_file(str(log), str(policy))
    assert "LX003" in {f.rule for f in report.findings}


def test_evidence_contains_line_and_match():
    report = scan_text("INFO login user=13812345678\n", "app.log")
    finding = next(f for f in report.findings if f.rule == "LX001")
    assert finding.line == 1 and "13812345678" in finding.evidence


def test_text_json_and_gate():
    report = scan_text("token=tok_abcdefghijklmnop\n")
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("logxray.__main__")
    assert cli.main(['--log', str(tmp_path / "missing-input")]) == 2

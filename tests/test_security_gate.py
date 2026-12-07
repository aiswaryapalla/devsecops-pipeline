import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import security_gate as gate  # noqa: E402


@pytest.fixture(autouse=True)
def no_real_step_summary(monkeypatch):
    """Keep the fake findings in these tests out of the real Actions run summary."""
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def sarif(tool, results, rules=None):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules or []}},
                                          "results": results}]}


def result(rule_id, level=None, sev=None, uri="app/app.py", line=10):
    r = {"ruleId": rule_id, "message": {"text": f"{rule_id} found"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]}
    if level:
        r["level"] = level
    if sev is not None:
        r["properties"] = {"security-severity": str(sev)}
    return r


def write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


def test_security_severity_wins_over_level(tmp_path):
    p = write(tmp_path, "trivy.sarif", sarif("Trivy", [result("CVE-2023-30861", level="warning", sev=9.8)]))
    [f] = gate.parse_sarif(p)
    assert f.severity == "critical"


def test_rule_level_used_when_result_has_none(tmp_path):
    rules = [{"id": "sqli", "defaultConfiguration": {"level": "error"}}]
    p = write(tmp_path, "semgrep.sarif", sarif("Semgrep", [result("sqli")], rules))
    [f] = gate.parse_sarif(p)
    assert f.severity == "high" and f.location == "app/app.py:10"


def test_suppressed_results_ignored(tmp_path):
    r = result("x", level="error")
    r["suppressions"] = [{"kind": "inSource"}]
    p = write(tmp_path, "s.sarif", sarif("Semgrep", [r]))
    assert gate.parse_sarif(p) == []


def test_audit_mode_never_fails(tmp_path):
    p = write(tmp_path, "s.sarif", sarif("Semgrep", [result("sqli", level="error")]))
    assert gate.main([str(p), "--mode", "audit"]) == 0


def test_enforce_mode_blocks_at_threshold(tmp_path):
    p = write(tmp_path, "s.sarif", sarif("Checkov", [result("CKV_AWS_24", level="warning")]))
    assert gate.main([str(p), "--mode", "enforce", "--block-on", "high"]) == 0
    assert gate.main([str(p), "--mode", "enforce", "--block-on", "medium"]) == 1


def test_missing_file_is_skipped(tmp_path):
    assert gate.main([str(tmp_path / "nope.sarif"), "--mode", "enforce"]) == 0


def test_summary_written_for_actions(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    p = write(tmp_path, "s.sarif", sarif("Gitleaks", [result("generic-api-key", level="error")]))
    gate.main([str(p)])
    text = summary.read_text()
    assert "Security gate" in text and "Gitleaks" in text and "would block" in text

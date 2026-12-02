import json

import pytest

from prguard.comment import find_comment_id, status_payload
from prguard.report import build_report, render_markdown, validate_report
from prguard.schema import Finding, FindingStatus, Severity


def make_finding(title="Unsafe output", message="Details", snippet="x()", status=FindingStatus.NEW):
    return Finding(
        id="fingerprint-1", tool="semgrep", rule_id="rule-x", title=title, severity=Severity.HIGH,
        file="src/app.py", line_start=3, line_end=3, message=message, snippet=snippet, status=status,
    )


def make_report(findings=None, passed=False):
    return build_report(
        {"pull_request_number": 4, "head_sha": "a" * 40, "base_sha": "b" * 40},
        findings if findings is not None else [make_finding()],
        {"passed": passed, "failures": [] if passed else ["fingerprint-1"]},
        "https://github.com/example/repo/actions/runs/123",
    )


def test_validate_report_rejects_oversize_invalid_version_and_invalid_schema():
    with pytest.raises(ValueError, match="maximum allowed size"):
        validate_report(b" " * (10 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="not valid JSON"):
        validate_report(b"not json")
    report = json.loads(make_report().model_dump_json())
    report["schema_version"] = 999
    with pytest.raises(ValueError, match="unsupported report schema version"):
        validate_report(report)
    report = json.loads(make_report().model_dump_json())
    report["unexpected"] = "extra"
    with pytest.raises(ValueError, match="invalid report schema"):
        validate_report(report)


def test_markdown_escapes_untrusted_text_and_emits_marker():
    report = make_report([make_finding(title="<img src=x onerror=alert(1)> `evil`", message="<script>alert(1)</script>", snippet="</code><b>owned</b>")])
    markdown = render_markdown(report)
    assert "<!-- prguard-report -->" in markdown
    assert "<img" not in markdown and "<script>" not in markdown
    assert "&lt;img" in markdown and "&lt;script&gt;" in markdown
    assert "<details>" in markdown
    assert "[Download scan artifact]" in markdown


def test_markdown_limits_findings_and_reports_fixed_findings():
    findings = [make_finding(title=f"finding {index}", status=FindingStatus.NEW) for index in range(3)]
    findings.append(make_finding(title="resolved", status=FindingStatus.FIXED))
    markdown = render_markdown(make_report(findings), max_findings=2)
    assert "Showing 2 of 3" in markdown
    assert "Fixed in this PR" in markdown
    assert "resolved" in markdown


def test_comment_marker_finds_existing_comment_and_status_is_policy_based():
    comments = [{"id": 11, "body": "other"}, {"id": 22, "body": "<!-- prguard-report -->\nreport"}]
    assert find_comment_id(comments) == 22
    assert find_comment_id([{"id": 2, "body": "no marker"}]) is None
    assert status_payload(False, "Policy failed") == {
        "state": "failure", "context": "PRGuard / policy", "description": "Policy failed"
    }

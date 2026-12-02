from datetime import date

import pytest

from prguard.diff import compare_findings, deduplicate
from prguard.policy import evaluate_findings, finding_is_in_scope, parse_policy
from prguard.schema import Finding, FindingStatus, Severity


def finding(fingerprint: str, rule_id: str = "rule-x", file: str = "src/app.py", severity: Severity = Severity.HIGH, status: FindingStatus = FindingStatus.NEW) -> Finding:
    return Finding(
        id=fingerprint, tool="semgrep", rule_id=rule_id, title="Test finding", severity=severity,
        file=file, line_start=1, line_end=1, status=status,
    )


def test_diff_classifies_new_existing_fixed_and_deduplicates():
    base = [finding("same"), finding("fixed"), finding("same")]
    pr = [finding("same"), finding("new"), finding("new")]
    assert len(deduplicate(base)) == 2
    results = {item.id: item.status for item in compare_findings(base, pr)}
    assert results == {
        "same": FindingStatus.EXISTING,
        "new": FindingStatus.NEW,
        "fixed": FindingStatus.FIXED,
    }


def test_policy_rejects_missing_ignore_reason_or_expiry():
    with pytest.raises(ValueError, match="reason"):
        parse_policy({"ignore": [{"fingerprint": "abc", "expires": "2027-01-01"}]})
    with pytest.raises(ValueError, match="expires"):
        parse_policy({"ignore": [{"fingerprint": "abc", "reason": "temporary"}]})
    with pytest.raises(ValueError, match="exactly one"):
        parse_policy({"ignore": [{"fingerprint": "abc", "rule_id": "rule-x", "reason": "x", "expires": "2027-01-01"}]})


def test_policy_applies_active_and_expired_ignores_with_stable_clock():
    policy = parse_policy("""
fail_on: [high, critical]
ignore:
  - fingerprint: active
    reason: reviewed temporary exception
    expires: 2027-01-02
  - fingerprint: expired
    reason: old exception
    expires: 2027-01-01
""")
    result = evaluate_findings([finding("active"), finding("expired"), finding("new")], policy, date(2027, 1, 2))
    assert result["passed"] is False
    assert result["failures"] == ["expired", "new"]
    assert result["findings"][0]["outcome"] == "ignored"
    assert result["expired_ignores"] == [{"selector": "expired", "expires": "2027-01-01", "reason": "old exception"}]


def test_policy_path_include_and_exclude_filters():
    policy = parse_policy({"include_paths": ["src/**"], "exclude_paths": ["**/generated/**"]})
    assert finding_is_in_scope(finding("included", file="src/app.py"), policy)
    assert not finding_is_in_scope(finding("outside", file="docs/readme.md"), policy)
    assert not finding_is_in_scope(finding("excluded", file="src/generated/api.py"), policy)


def test_policy_rejects_unknown_settings_and_invalid_values():
    with pytest.raises(ValueError, match="critical.*high.*medium.*low.*info"):
        parse_policy({"fail_on": ["blocker"]})
    with pytest.raises(ValueError, match="unknown scanner"):
        parse_policy({"scanners": {"secrets": True}})
    with pytest.raises(ValueError, match="fuzz_duration"):
        parse_policy({"fuzz_duration": 121})
    with pytest.raises(ValueError, match="invalid policy YAML"):
        parse_policy("fail_on: [high\n")


def test_policy_warn_gate_and_fixed_findings_do_not_fail():
    policy = parse_policy({"fail_on": ["high"], "warn_on": ["medium"]})
    result = evaluate_findings([
        finding("warn", severity=Severity.MEDIUM),
        finding("fixed", status=FindingStatus.FIXED),
    ], policy)
    assert result["passed"] is True
    assert result["warnings"] == ["warn"]
    assert [entry["id"] for entry in result["findings"]] == ["warn"]

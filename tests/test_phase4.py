import pytest

from prguard.fingerprints import fuzz_fingerprint, normalize_snippet, sast_fingerprint
from prguard.schema import Finding, Severity
from prguard.semgrep import parse_semgrep


def test_sast_fingerprint_is_stable_across_line_shift_and_formatting():
    first = sast_fingerprint("rule.sql", "src/app.py", "query = execute(user_input)  # unsafe\n")
    shifted = sast_fingerprint("rule.sql", "src/app.py", "\n\nquery=execute(user_input) # moved")
    assert first == shifted


def test_sast_fingerprint_preserves_string_literal_content():
    assert normalize_snippet('send("hello world")') != normalize_snippet('send("helloworld")')


def test_fuzz_fingerprint_uses_only_top_frames_and_normalizes_spacing():
    first = fuzz_fingerprint("IndexError", [" parser.py:4  in parse ", "main.py:8"], top_n=1)
    same = fuzz_fingerprint("IndexError", ["parser.py:4 in parse", "different.py:9"], top_n=1)
    assert first == same
    assert first != fuzz_fingerprint("ValueError", ["parser.py:4 in parse"], top_n=1)


def test_semgrep_parser_normalizes_findings_and_fingerprints():
    raw = {
        "results": [{
            "check_id": "python.lang.security.audit.sql-injection",
            "path": "src/app.py",
            "start": {"line": 10},
            "end": {"line": 11},
            "extra": {
                "severity": "ERROR",
                "message": "Unsafe SQL query\nDetails",
                "lines": "query = execute(user_input)",
                "metadata": {"cwe": ["CWE-89"], "references": ["https://example.invalid/rule"]},
            },
        }],
    }
    finding = parse_semgrep(raw)[0]
    assert finding.id == sast_fingerprint(finding.rule_id, finding.file, finding.snippet)
    assert finding.severity is Severity.HIGH
    assert finding.cwe == "CWE-89"
    assert finding.references == ("https://example.invalid/rule",)
    assert finding.line_start == 10 and finding.line_end == 11
    assert Finding.model_validate(finding.model_dump()) == finding


def test_semgrep_parser_rejects_malformed_results():
    with pytest.raises(ValueError, match="results list"):
        parse_semgrep({"results": {}})
    with pytest.raises(ValueError, match="missing required fields"):
        parse_semgrep({"results": [{}]})


def test_finding_schema_rejects_extra_fields():
    with pytest.raises(Exception):
        Finding.model_validate({
            "id": "fingerprint", "tool": "semgrep", "rule_id": "rule", "title": "Title",
            "severity": "high", "file": "a.py", "line_start": 1, "line_end": 1,
            "unexpected": "not allowed",
        })

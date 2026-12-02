"""Parse Semgrep JSON results into PRGuard's normalized SAST findings."""
import json
from collections.abc import Mapping
from typing import Any

from .fingerprints import sast_fingerprint
from .schema import Finding, FindingKind, FindingStatus, Severity

_SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.INFO,
}


def _string(value: Any, default: str = "") -> str:
    return value if isinstance(value, str) else default


def parse_semgrep(data: str | bytes | Mapping[str, Any]) -> list[Finding]:
    """Parse Semgrep's JSON document, rejecting malformed top-level structures."""
    if isinstance(data, (str, bytes)):
        try:
            payload = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("invalid Semgrep JSON") from error
    else:
        payload = data
    if not isinstance(payload, Mapping) or not isinstance(payload.get("results"), list):
        raise ValueError("Semgrep JSON must be an object with a results list")

    findings: list[Finding] = []
    for index, result in enumerate(payload["results"]):
        if not isinstance(result, Mapping):
            raise ValueError(f"Semgrep result at index {index} must be an object")
        check_id = result.get("check_id")
        path = result.get("path")
        start = result.get("start")
        end = result.get("end")
        extra = result.get("extra")
        if not isinstance(check_id, str) or not isinstance(path, str) or not isinstance(start, Mapping) or not isinstance(extra, Mapping):
            raise ValueError(f"Semgrep result at index {index} is missing required fields")
        line_start = start.get("line")
        end_line = end.get("line") if isinstance(end, Mapping) else line_start
        if not isinstance(line_start, int) or isinstance(line_start, bool) or not isinstance(end_line, int) or isinstance(end_line, bool):
            raise ValueError(f"Semgrep result at index {index} has invalid line information")
        severity_name = _string(extra.get("severity"), "WARNING").upper()
        severity = _SEVERITY_MAP.get(severity_name, Severity.MEDIUM)
        message = _string(extra.get("message"))
        snippet = _string(extra.get("lines"))
        metadata = extra.get("metadata")
        metadata = metadata if isinstance(metadata, Mapping) else {}
        cwe_value = metadata.get("cwe")
        if isinstance(cwe_value, list):
            cwe = ", ".join(str(item) for item in cwe_value)
        elif cwe_value is not None:
            cwe = str(cwe_value)
        else:
            cwe = None
        references_value = metadata.get("references", [])
        references = tuple(str(item) for item in references_value) if isinstance(references_value, list) else ()
        fingerprint = sast_fingerprint(check_id, path, snippet)
        findings.append(Finding(
            id=fingerprint,
            tool="semgrep",
            rule_id=check_id,
            title=message.splitlines()[0][:200] if message else check_id,
            severity=severity,
            cwe=cwe,
            file=path,
            line_start=line_start,
            line_end=max(line_start, end_line),
            snippet=snippet,
            message=message,
            fix_hint=_string(extra.get("fix")) or None,
            kind=FindingKind.SAST,
            status=FindingStatus.NEW,
            references=references,
        ))
    return findings

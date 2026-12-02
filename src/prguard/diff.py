"""Fingerprint-based comparison of base and pull-request findings."""
from collections.abc import Iterable

from .schema import Finding, FindingStatus


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    """Keep one finding per fingerprint while preserving first-seen order."""
    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.id, finding)
    return list(unique.values())


def compare_findings(base: Iterable[Finding], pull_request: Iterable[Finding]) -> list[Finding]:
    """Classify PR findings as new or existing and base-only findings as fixed."""
    base_unique = {finding.id: finding for finding in deduplicate(base)}
    pr_unique = {finding.id: finding for finding in deduplicate(pull_request)}
    results: list[Finding] = []
    for fingerprint, finding in pr_unique.items():
        status = FindingStatus.EXISTING if fingerprint in base_unique else FindingStatus.NEW
        results.append(finding.model_copy(update={"status": status}))
    for fingerprint, finding in base_unique.items():
        if fingerprint not in pr_unique:
            results.append(finding.model_copy(update={"status": FindingStatus.FIXED}))
    return results

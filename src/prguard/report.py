"""Validate scan artifacts and render safe Markdown reports."""
import json
import re
from collections.abc import Mapping
from html import escape
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .schema import Finding, FindingStatus, SCHEMA_VERSION

MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
MAX_FINDINGS = 2_000
MAX_TEXT_LENGTH = 20_000


class ReportMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pull_request_number: int = Field(ge=1)
    head_sha: str = Field(pattern=r"^[0-9a-fA-F]{40}$")
    base_sha: str = Field(pattern=r"^[0-9a-fA-F]{40}$")


class PolicyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passed: bool
    failures: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    expired_ignores: list[dict[str, str]] = Field(default_factory=list)


class PRGuardReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1)
    metadata: ReportMetadata
    findings: list[Finding] = Field(max_length=MAX_FINDINGS)
    policy_result: PolicyResult
    artifact_url: str | None = Field(default=None, pattern=r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+$")


def validate_report(data: bytes | str | Mapping[str, Any]) -> PRGuardReport:
    """Reject oversized, invalid, or excessively large reports before rendering."""
    if isinstance(data, bytes):
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError("report exceeds maximum allowed size")
        try:
            raw: Any = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("report is not valid JSON") from error
    elif isinstance(data, str):
        encoded = data.encode("utf-8")
        if len(encoded) > MAX_ARTIFACT_BYTES:
            raise ValueError("report exceeds maximum allowed size")
        try:
            raw = json.loads(data)
        except json.JSONDecodeError as error:
            raise ValueError("report is not valid JSON") from error
    else:
        raw = data
    try:
        report = PRGuardReport.model_validate(raw)
    except ValidationError as error:
        raise ValueError(f"invalid report schema: {error}") from error
    if report.schema_version != SCHEMA_VERSION:
        raise ValueError(f"unsupported report schema version: {report.schema_version}")
    for finding in report.findings:
        for field_name in ("title", "message", "snippet", "file", "rule_id", "fix_hint"):
            value = getattr(finding, field_name, None)
            if value is not None and len(value) > MAX_TEXT_LENGTH:
                raise ValueError(f"finding {finding.id} field {field_name} exceeds maximum length")
        if finding.reproducer_input and len(finding.reproducer_input) > 16_384:
            raise ValueError(f"finding {finding.id} reproducer_input exceeds maximum length")
    return report


def _safe_text(value: str, limit: int = 500) -> str:
    compact = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    compact = compact.replace("\r", " ").replace("\n", " ")
    compact = escape(compact[:limit], quote=True)
    return compact.replace("`", "&#96;")


def render_markdown(report: PRGuardReport, max_findings: int = 20) -> str:
    """Render only escaped, bounded finding fields; no untrusted HTML is interpreted."""
    if max_findings < 1:
        raise ValueError("max_findings must be at least 1")
    new_findings = [finding for finding in report.findings if finding.status is FindingStatus.NEW]
    fixed_findings = [finding for finding in report.findings if finding.status is FindingStatus.FIXED]
    status = "PASS" if report.policy_result.passed else "FAIL"
    lines = [
        "<!-- prguard-report -->",
        f"## PRGuard security report — {status}",
        f"New findings: **{len(new_findings)}** · Fixed: **{len(fixed_findings)}** · Warnings: **{len(report.policy_result.warnings)}**",
        "",
    ]
    if new_findings:
        lines.extend(["### New findings", "", "| Severity | Finding | Location |", "|---|---|---|"])
        for finding in new_findings[:max_findings]:
            lines.append(
                f"| {_safe_text(finding.severity.value)} | {_safe_text(finding.title)} | "
                f"{_safe_text(finding.file)}:{finding.line_start} |"
            )
        if len(new_findings) > max_findings:
            lines.append(f"\n_Showing {max_findings} of {len(new_findings)} new findings._")
        details = []
        for finding in new_findings[:max_findings]:
            details.append(
                f"<details><summary>{_safe_text(finding.title)}</summary>\n\n"
                f"**Rule:** {_safe_text(finding.rule_id)}  \n"
                f"**Message:** {_safe_text(finding.message, 1_000)}  \n"
                f"**Snippet:** <code>{_safe_text(finding.snippet, 1_000)}</code>\n\n</details>"
            )
        lines.extend(["", *details])
    else:
        lines.append("No new findings were detected.")
    if fixed_findings:
        lines.extend(["", "### Fixed in this PR"])
        lines.extend(f"- **{_safe_text(item.title)}** — {_safe_text(item.file)}:{item.line_start}" for item in fixed_findings[:max_findings])
    if report.policy_result.expired_ignores:
        lines.extend(["", "### Expired ignore rules (no longer applied)"])
        lines.extend(
            f"- {_safe_text(item.get('selector', 'unknown'))}: expired {_safe_text(item.get('expires', 'unknown'))}"
            for item in report.policy_result.expired_ignores[:max_findings]
        )
    if report.artifact_url and report.artifact_url.startswith("https://github.com/"):
        lines.extend(["", f"[Download scan artifact]({report.artifact_url})"])
    return "\n".join(lines)


def build_report(
    metadata: dict[str, Any], findings: list[Finding], policy_result: dict[str, Any], artifact_url: str | None = None
) -> PRGuardReport:
    """Construct a validated report from trusted pipeline components."""
    return PRGuardReport.model_validate({
        "schema_version": SCHEMA_VERSION,
        "metadata": metadata,
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "policy_result": policy_result,
        "artifact_url": artifact_url,
    })

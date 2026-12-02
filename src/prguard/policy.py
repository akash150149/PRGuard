"""Validated YAML policy configuration and finding gate decisions."""
from datetime import date
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .schema import Finding, FindingStatus, Severity

_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class IgnoreRule(BaseModel):
    """An expiring exception for one fingerprint or rule/path combination."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str | None = None
    rule_id: str | None = None
    path: str | None = None
    reason: str = Field(min_length=1)
    expires: date

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("reason must not be blank")
        return value.strip()

    @model_validator(mode="after")
    def require_selector(self) -> "IgnoreRule":
        if bool(self.fingerprint) == bool(self.rule_id):
            raise ValueError("specify exactly one of fingerprint or rule_id")
        if self.path and not self.rule_id:
            raise ValueError("path can only be used with rule_id")
        return self


class PolicyConfig(BaseModel):
    """User configuration for scanner switches, paths and severity gates."""

    model_config = ConfigDict(extra="forbid")

    fail_on: list[Severity] = Field(default_factory=lambda: [Severity.HIGH, Severity.CRITICAL])
    warn_on: list[Severity] = Field(default_factory=lambda: [Severity.MEDIUM])
    scanners: dict[str, bool] = Field(default_factory=lambda: {"sast": True, "fuzz": True})
    fuzz_duration: int = Field(default=90, ge=1, le=120)
    fuzz_targets: list[str] = Field(default_factory=list)
    include_paths: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=list)
    max_findings_in_comment: int = Field(default=20, ge=1, le=100)
    ai: dict[str, Any] = Field(default_factory=lambda: {"enabled": False})
    ignore: list[IgnoreRule] = Field(default_factory=list)

    @field_validator("scanners")
    @classmethod
    def validate_scanner_names(cls, value: dict[str, bool]) -> dict[str, bool]:
        allowed = {"sast", "fuzz"}
        unknown = set(value) - allowed
        if unknown:
            raise ValueError(f"unknown scanner(s): {', '.join(sorted(unknown))}")
        return value

    @field_validator("ai")
    @classmethod
    def validate_ai_settings(cls, value: dict[str, Any]) -> dict[str, Any]:
        allowed = {"enabled", "provider", "max_findings", "max_tokens"}
        unknown = set(value) - allowed
        if unknown:
            raise ValueError(f"unknown AI setting(s): {', '.join(sorted(unknown))}")
        if "enabled" in value and not isinstance(value["enabled"], bool):
            raise ValueError("ai.enabled must be a boolean")
        if "provider" in value and value["provider"] not in {"gemini", "claude", "openai", "ollama"}:
            raise ValueError("ai.provider must be gemini, claude, openai, or ollama")
        for key in ("max_findings", "max_tokens"):
            if key in value and (not isinstance(value[key], int) or isinstance(value[key], bool) or value[key] < 1):
                raise ValueError(f"ai.{key} must be a positive integer")
        return value


def parse_policy(source: str | bytes | dict[str, Any]) -> PolicyConfig:
    """Load YAML or a mapping and return validated settings with actionable errors."""
    if isinstance(source, dict):
        raw: Any = source
    else:
        try:
            raw = yaml.safe_load(source)
        except yaml.YAMLError as error:
            raise ValueError(f"invalid policy YAML: {error}") from error
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("policy must be a YAML mapping/object")
    try:
        return PolicyConfig.model_validate(raw)
    except ValidationError as error:
        details = "; ".join(
            f"{'.'.join(str(part) for part in item['loc'])}: {item['msg']}"
            for item in error.errors()
        )
        raise ValueError(f"invalid policy: {details}") from error


def _path_matches(pattern: str, file_path: str) -> bool:
    normalized = file_path.replace("\\", "/").lstrip("./")
    if fnmatchcase(normalized, pattern):
        return True
    return "**" in pattern and PurePosixPath(normalized).match(pattern)


def finding_is_in_scope(finding: Finding, policy: PolicyConfig) -> bool:
    """Apply include/exclude path filters; excludes take precedence."""
    if any(_path_matches(pattern, finding.file) for pattern in policy.exclude_paths):
        return False
    return not policy.include_paths or any(
        _path_matches(pattern, finding.file) for pattern in policy.include_paths
    )


def evaluate_findings(
    findings: list[Finding], policy: PolicyConfig, today: date | None = None
) -> dict[str, Any]:
    """Apply scope, expiry and severity gates to findings from the current PR."""
    evaluation_date = today or date.today()
    expired_ignores: list[dict[str, str]] = []
    active_ignores: list[IgnoreRule] = []
    for rule in policy.ignore:
        description = rule.fingerprint or rule.rule_id or "unknown selector"
        if rule.expires < evaluation_date:
            expired_ignores.append({"selector": description, "expires": rule.expires.isoformat(), "reason": rule.reason})
        else:
            active_ignores.append(rule)

    evaluated: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []
    for finding in findings:
        if finding.status is FindingStatus.FIXED or not finding_is_in_scope(finding, policy):
            continue
        matched_ignore = next((rule for rule in active_ignores if (
            rule.fingerprint == finding.id
            or (rule.rule_id == finding.rule_id and (rule.path is None or _path_matches(rule.path, finding.file)))
        )), None)
        ignored = matched_ignore is not None
        outcome = "ignored" if ignored else "pass"
        if not ignored and _SEVERITY_ORDER[finding.severity] >= min(
            (_SEVERITY_ORDER[severity] for severity in policy.fail_on), default=99
        ):
            outcome = "fail"
            failures.append(finding.id)
        elif not ignored and _SEVERITY_ORDER[finding.severity] >= min(
            (_SEVERITY_ORDER[severity] for severity in policy.warn_on), default=99
        ):
            outcome = "warn"
            warnings.append(finding.id)
        evaluated.append({"id": finding.id, "status": finding.status.value, "outcome": outcome})

    return {
        "passed": not failures,
        "failures": failures,
        "warnings": warnings,
        "findings": evaluated,
        "expired_ignores": expired_ignores,
    }

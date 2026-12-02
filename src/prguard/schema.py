"""Versioned, normalized finding schema shared by scanner plugins."""
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingKind(str, Enum):
    SAST = "sast"
    FUZZ_CRASH = "fuzz_crash"


class FindingStatus(str, Enum):
    NEW = "new"
    EXISTING = "existing"
    FIXED = "fixed"


class Finding(BaseModel):
    """One normalized scanner result; `id` is its stable fingerprint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = SCHEMA_VERSION
    id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: Severity
    cwe: str | None = None
    file: str = Field(min_length=1)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    snippet: str = ""
    message: str = ""
    fix_hint: str | None = None
    kind: FindingKind = FindingKind.SAST
    status: FindingStatus = FindingStatus.NEW
    references: tuple[str, ...] = ()
    crash_type: str | None = None
    stack_hash: str | None = None
    reproducer_input: str | None = None

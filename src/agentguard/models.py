"""Core data models for AgentGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Category(str, Enum):
    """Security rule category."""

    UNICODE_STEALTH = "unicode-stealth"
    PROMPT_INJECTION = "prompt-injection"
    MCP_CONFIG = "mcp-config"
    SECRETS = "secrets"


@dataclass(frozen=True)
class RuleMeta:
    """Static metadata describing a detection rule."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    category: Category
    cwe: str | None = None
    owasp_llm: str | None = None
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "category": self.category.value,
            "cwe": self.cwe,
            "owasp_llm": self.owasp_llm,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class Finding:
    """A single security finding located in a scanned file."""

    rule_id: str
    title: str
    message: str
    severity: Severity
    category: Category
    file_path: str
    line: int
    column: int = 1
    snippet: str = ""
    remediation: str = ""
    cwe: str | None = None
    owasp_llm: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "message": self.message,
            "severity": self.severity.value,
            "category": self.category.value,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "owasp_llm": self.owasp_llm,
        }


@dataclass
class ScanConfig:
    """Configuration options controlling a scan."""

    fail_on: Severity = Severity.HIGH
    min_severity: Severity = Severity.LOW
    ignore_rules: set[str] = field(default_factory=set)
    exclude_patterns: list[str] = field(default_factory=list)
    scan_all_files: bool = False
    max_file_size_bytes: int = 1_048_576  # 1 MiB
    custom_rules_file: Path | None = None
    baseline_file: Path | None = None
    only_files: set[Path] | None = None


@dataclass
class ScanResult:
    """Aggregated outcome of scanning one or more paths."""

    target: str
    files_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    baselined_count: int = 0

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def should_fail(self, fail_on: Severity) -> bool:
        return any(f.severity >= fail_on for f in self.findings)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.file_path, f.line, f.column, f.rule_id),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": len(self.files_scanned),
            "total_findings": len(self.findings),
            "baselined_count": self.baselined_count,
            "summary": self.counts_by_severity,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
        }

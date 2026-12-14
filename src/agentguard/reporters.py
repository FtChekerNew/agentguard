"""Output formatters for terminal, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from agentguard import __version__
from agentguard.models import ScanResult, Severity
from agentguard.rules import ALL_RULES

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "\033[1;31m",  # bold red
    Severity.HIGH: "\033[31m",        # red
    Severity.MEDIUM: "\033[33m",      # yellow
    Severity.LOW: "\033[36m",         # cyan
}
_ANSI_GREEN = "\033[32m"

_SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

_SARIF_SCORES: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
}


def _supports_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def format_terminal(result: ScanResult, *, no_color: bool = False) -> str:
    """Format scan results as human-readable terminal output."""
    use_color = _supports_color(no_color)

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_ANSI_RESET}" if use_color else text

    lines: list[str] = []
    header = f"AgentGuard v{__version__} — scanned {len(result.files_scanned)} file(s)"
    lines.append(paint(header, _ANSI_BOLD))

    if result.errors:
        lines.append("")
        for err in result.errors:
            lines.append(paint(f"ERROR: {err}", _ANSI_COLORS[Severity.CRITICAL]))

    sorted_findings = result.sorted_findings()
    if not sorted_findings:
        lines.append(paint("No security issues found.", _ANSI_GREEN))
        return "\n".join(lines)

    lines.append("")
    for finding in sorted_findings:
        sev_label = finding.severity.value.upper().ljust(8)
        sev_badge = paint(f"[{sev_label}]", _ANSI_COLORS[finding.severity])
        loc = f"{finding.file_path}:{finding.line}:{finding.column}"
        lines.append(f"{sev_badge} {paint(finding.rule_id, _ANSI_BOLD)} {finding.title}")
        lines.append(f"  Location: {loc}")
        lines.append(f"  Detail:   {finding.message}")
        if finding.snippet:
            lines.append(f"  Snippet:  {paint(finding.snippet, _ANSI_DIM)}")
        if finding.remediation:
            lines.append(f"  Fix:      {finding.remediation}")
        lines.append("")

    counts = result.counts_by_severity
    summary = (
        f"Summary: {len(sorted_findings)} finding(s) "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']})"
    )
    lines.append(paint(summary, _ANSI_BOLD))
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Format scan results as pretty-printed JSON."""
    payload = {
        "tool": "agentguard",
        "version": __version__,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_markdown(result: ScanResult) -> str:
    """Format scan results as a Markdown report (ideal for PR comments / job summaries)."""
    counts = result.counts_by_severity
    sorted_findings = result.sorted_findings()

    lines: list[str] = [
        f"## AgentGuard Security Report (`v{__version__}`)",
        "",
        (
            f"- **Files scanned:** {len(result.files_scanned)}\n"
            f"- **Total findings:** {len(sorted_findings)} "
            f"(Critical: **{counts['critical']}**, High: **{counts['high']}**, "
            f"Medium: **{counts['medium']}**, Low: **{counts['low']}**)"
        ),
        "",
    ]

    if not sorted_findings:
        lines.append("No security issues detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Location | Message |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for finding in sorted_findings:
        msg = finding.message.replace("|", "\\|").replace("\n", " ")
        loc = f"`{finding.file_path}:{finding.line}`"
        sev = finding.severity.value.upper()
        lines.append(f"| **{sev}** | `{finding.rule_id}` | {loc} | {msg} |")

    return "\n".join(lines)


def format_sarif(result: ScanResult) -> str:
    """Format scan results as SARIF 2.1.0 for GitHub Code Scanning."""
    rules_sarif: list[dict[str, Any]] = []
    for meta in ALL_RULES:
        tags = ["security", "ai-agent", meta.category.value]
        if meta.cwe:
            tags.append(f"external/cwe/{meta.cwe.lower()}")
        if meta.owasp_llm:
            tags.append(f"owasp-llm/{meta.owasp_llm.lower()}")
        rules_sarif.append(
            {
                "id": meta.rule_id,
                "name": meta.title.replace(" ", ""),
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "help": {"text": meta.remediation or meta.description},
                "defaultConfiguration": {"level": _SARIF_LEVELS[meta.severity]},
                "properties": {
                    "tags": tags,
                    "precision": "high",
                    "security-severity": _SARIF_SCORES[meta.severity],
                },
            }
        )

    results_sarif: list[dict[str, Any]] = []
    for finding in result.sorted_findings():
        results_sarif.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVELS[finding.severity],
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {
                                "startLine": max(1, finding.line),
                                "startColumn": max(1, finding.column),
                            },
                        }
                    }
                ],
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/FtChekerNew/agentguard",
                        "rules": rules_sarif,
                    }
                },
                "results": results_sarif,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)

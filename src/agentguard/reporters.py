"""Output formatters for terminal, JSON, Markdown, HTML, and SARIF 2.1.0."""

from __future__ import annotations

import html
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


_HTML_SEV_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#ef4444",
    Severity.HIGH: "#f97316",
    Severity.MEDIUM: "#eab308",
    Severity.LOW: "#38bdf8",
}


def format_html(result: ScanResult) -> str:
    """Format scan results as a self-contained dark-mode HTML audit report."""
    counts = result.counts_by_severity
    sorted_findings = result.sorted_findings()
    safe_target = html.escape(result.target)
    safe_version = html.escape(__version__)

    rows_html: list[str] = []
    for finding in sorted_findings:
        sev_color = _HTML_SEV_COLORS[finding.severity]
        sev_label = html.escape(finding.severity.value.upper())
        rule_id = html.escape(finding.rule_id)
        title = html.escape(finding.title)
        loc = html.escape(f"{finding.file_path}:{finding.line}:{finding.column}")
        msg = html.escape(finding.message)
        snippet_html = (
            f"<code>{html.escape(finding.snippet)}</code>"
            if finding.snippet
            else ""
        )
        fix_html = html.escape(finding.remediation)
        rows_html.append(
            "<tr>"
            f"<td><span class='badge' style='background:{sev_color}'>{sev_label}</span></td>"
            f"<td><strong>{rule_id}</strong><br><small>{title}</small></td>"
            f"<td><code>{loc}</code></td>"
            f"<td>{msg}<br>{snippet_html}</td>"
            f"<td>{fix_html}</td>"
            "</tr>"
        )

    body_section = (
        "<table><thead><tr>"
        "<th>Severity</th><th>Rule</th><th>Location</th>"
        "<th>Detail</th><th>Remediation</th>"
        "</tr></thead><tbody>"
        + "\n".join(rows_html)
        + "</tbody></table>"
        if rows_html
        else "<p class='clean'>No security issues detected.</p>"
    )

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>AgentGuard Security Report ({safe_version})</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;"
        "margin:2rem auto;max-width:1100px;padding:0 1rem;}"
        "h1{margin-bottom:0.25rem;color:#f8fafc;}"
        ".meta{color:#94a3b8;margin-bottom:1.5rem;}"
        ".cards{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1.5rem;}"
        ".card{background:#1e293b;padding:0.9rem 1.2rem;border-radius:8px;min-width:120px;}"
        "table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;"
        "overflow:hidden;}"
        "th,td{padding:0.75rem;text-align:left;border-bottom:1px solid #334155;"
        "vertical-align:top;}"
        "th{background:#0b1220;color:#cbd5e1;font-size:0.85rem;text-transform:uppercase;}"
        "code{background:#0b1220;padding:0.15rem 0.35rem;border-radius:4px;"
        "font-size:0.85rem;color:#bae6fd;word-break:break-all;}"
        ".badge{color:#0f172a;font-weight:700;padding:0.2rem 0.5rem;border-radius:4px;"
        "font-size:0.75rem;}"
        ".clean{background:#14532d;color:#bbf7d0;padding:1rem;border-radius:8px;}"
        "</style></head><body>"
        f"<h1>AgentGuard Security Report <small>v{safe_version}</small></h1>"
        f"<p class='meta'>Target: <code>{safe_target}</code> | "
        f"Files scanned: {len(result.files_scanned)} | "
        f"Baselined: {result.baselined_count}</p>"
        "<div class='cards'>"
        f"<div class='card'><strong>Critical</strong><div>{counts['critical']}</div></div>"
        f"<div class='card'><strong>High</strong><div>{counts['high']}</div></div>"
        f"<div class='card'><strong>Medium</strong><div>{counts['medium']}</div></div>"
        f"<div class='card'><strong>Low</strong><div>{counts['low']}</div></div>"
        "</div>"
        f"{body_section}"
        "</body></html>"
    )

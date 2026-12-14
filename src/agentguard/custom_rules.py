"""Loader for user-defined JSON security rule packs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agentguard.models import Category, Finding, RuleMeta, Severity
from agentguard.rules import RuleScanner


class CustomRuleError(ValueError):
    """Raised when a custom rule pack file is invalid or unreadable."""


def _parse_category(raw: Any) -> Category:
    if raw is None:
        return Category.PROMPT_INJECTION
    if not isinstance(raw, str):
        raise CustomRuleError(f"Invalid rule category: {raw!r}")
    try:
        return Category(raw.strip().lower())
    except ValueError as exc:
        valid = ", ".join(c.value for c in Category)
        raise CustomRuleError(
            f"Unknown rule category '{raw}'. Choose from: {valid}"
        ) from exc


def _parse_severity(raw: Any) -> Severity:
    if raw is None:
        return Severity.MEDIUM
    if not isinstance(raw, str):
        raise CustomRuleError(f"Invalid rule severity: {raw!r}")
    try:
        return Severity(raw.strip().lower())
    except ValueError as exc:
        valid = ", ".join(s.value for s in Severity)
        raise CustomRuleError(
            f"Unknown rule severity '{raw}'. Choose from: {valid}"
        ) from exc


def _make_regex_scanner(
    meta: RuleMeta,
    compiled: re.Pattern[str],
    custom_message: str | None,
) -> RuleScanner:
    def _scan(content: str, file_path: str) -> list[Finding]:
        findings: list[Finding] = []
        for line_no, line in enumerate(content.splitlines(), start=1):
            match = compiled.search(line)
            if not match:
                continue
            msg = (
                custom_message
                if custom_message
                else f"{meta.title}: matched {match.group(0)!r}."
            )
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=msg,
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=match.start() + 1,
                    snippet=line.strip()[:140],
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )
        return findings

    return _scan


def load_custom_rules(path: str | Path) -> tuple[list[RuleMeta], list[RuleScanner]]:
    """Load and compile custom regex rules from a JSON rule pack file."""
    rules_path = Path(path)
    if not rules_path.is_file():
        raise CustomRuleError(f"Custom rules file does not exist: {rules_path}")

    try:
        payload = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CustomRuleError(f"Failed to parse custom rules file {rules_path}: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("rules"), list):
        raise CustomRuleError("Custom rules JSON must be an object with a 'rules' list.")

    metas: list[RuleMeta] = []
    scanners: list[RuleScanner] = []

    for idx, entry in enumerate(payload["rules"]):
        if not isinstance(entry, dict):
            raise CustomRuleError(f"Rule entry at index {idx} must be an object.")

        rule_id = entry.get("rule_id")
        title = entry.get("title")
        pattern = entry.get("pattern")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise CustomRuleError(f"Rule at index {idx} is missing a non-empty 'rule_id'.")
        if not isinstance(title, str) or not title.strip():
            raise CustomRuleError(f"Rule '{rule_id}' is missing a non-empty 'title'.")
        if not isinstance(pattern, str) or not pattern:
            raise CustomRuleError(f"Rule '{rule_id}' is missing a non-empty 'pattern'.")

        severity = _parse_severity(entry.get("severity"))
        category = _parse_category(entry.get("category"))
        case_sensitive = bool(entry.get("case_sensitive", False))
        flags = 0 if case_sensitive else re.IGNORECASE

        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            raise CustomRuleError(
                f"Rule '{rule_id}' has invalid regex {pattern!r}: {exc}"
            ) from exc

        description = str(entry.get("description") or title).strip()
        remediation = str(entry.get("remediation") or "").strip()
        custom_message = entry.get("message")
        msg_str = str(custom_message).strip() if isinstance(custom_message, str) else None
        cwe = str(entry["cwe"]).strip() if isinstance(entry.get("cwe"), str) else None
        owasp_llm = (
            str(entry["owasp_llm"]).strip()
            if isinstance(entry.get("owasp_llm"), str)
            else None
        )

        meta = RuleMeta(
            rule_id=rule_id.strip().upper(),
            title=title.strip(),
            description=description,
            severity=severity,
            category=category,
            cwe=cwe,
            owasp_llm=owasp_llm,
            remediation=remediation,
        )
        metas.append(meta)
        scanners.append(_make_regex_scanner(meta, compiled, msg_str))

    return metas, scanners

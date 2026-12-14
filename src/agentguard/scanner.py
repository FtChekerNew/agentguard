"""Core scan orchestration, inline suppression, and deduplication."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from agentguard.baseline import filter_baselined, load_baseline
from agentguard.custom_rules import CustomRuleError, load_custom_rules
from agentguard.discovery import discover_files
from agentguard.models import Finding, ScanConfig, ScanResult
from agentguard.rules import RULE_SCANNERS, RuleScanner

# Supports: `agentguard: ignore` or `agentguard: ignore[AG202, AG205]`
_IGNORE_DIRECTIVE_RE = re.compile(
    r"agentguard\s*:\s*ignore(?:\s*\[\s*([A-Za-z0-9_,\s]+)\s*\])?",
    re.IGNORECASE,
)


def _extract_line_suppressions(lines: list[str]) -> dict[int, set[str] | None]:
    """Return mapping of 1-based line number -> set of ignored rule IDs (None = ignore all)."""
    suppressions: dict[int, set[str] | None] = {}
    for line_no, line in enumerate(lines, start=1):
        match = _IGNORE_DIRECTIVE_RE.search(line)
        if not match:
            continue
        raw_ids = match.group(1)
        if not raw_ids:
            suppressions[line_no] = None
        else:
            ids = {item.strip().upper() for item in raw_ids.split(",") if item.strip()}
            if line_no in suppressions:
                existing = suppressions[line_no]
                if existing is not None:
                    existing.update(ids)
            else:
                suppressions[line_no] = ids
    return suppressions


def _is_suppressed(finding: Finding, suppressions: dict[int, set[str] | None]) -> bool:
    """Check whether a finding is suppressed on its own line or the immediately preceding line."""
    for check_line in (finding.line, finding.line - 1):
        if check_line in suppressions:
            allowed = suppressions[check_line]
            if allowed is None or finding.rule_id.upper() in allowed:
                return True
    return False


def scan_text(
    content: str,
    file_path: str = "<memory>",
    config: ScanConfig | None = None,
    extra_scanners: Sequence[RuleScanner] | None = None,
) -> list[Finding]:
    """Run all active security rules on an in-memory text payload."""
    cfg = config or ScanConfig()
    ignore_upper = {r.upper() for r in cfg.ignore_rules}
    lines = content.splitlines()
    suppressions = _extract_line_suppressions(lines)

    raw_findings: list[Finding] = []
    scanners = list(RULE_SCANNERS)
    if extra_scanners:
        scanners.extend(extra_scanners)
    for rule_fn in scanners:
        raw_findings.extend(rule_fn(content, file_path))

    filtered: list[Finding] = []
    seen: set[tuple[str, str, int, int, str]] = set()
    for finding in raw_findings:
        if finding.rule_id.upper() in ignore_upper:
            continue
        if finding.severity < cfg.min_severity:
            continue
        if _is_suppressed(finding, suppressions):
            continue
        key = (finding.rule_id, finding.file_path, finding.line, finding.column, finding.message)
        if key in seen:
            continue
        seen.add(key)
        filtered.append(finding)

    return filtered


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def scan_path(target: str | Path, config: ScanConfig | None = None) -> ScanResult:
    """Discover and scan target file or directory."""
    cfg = config or ScanConfig()
    target_path = Path(target)
    result = ScanResult(target=str(target_path))

    if not target_path.exists():
        result.errors.append(f"Target path does not exist: {target_path}")
        return result

    extra_scanners: list[RuleScanner] = []
    if cfg.custom_rules_file is not None:
        try:
            _, extra_scanners = load_custom_rules(cfg.custom_rules_file)
        except (CustomRuleError, OSError) as exc:
            result.errors.append(str(exc))
            return result

    baseline_fps: set[str] | None = None
    if cfg.baseline_file is not None:
        try:
            baseline_fps = load_baseline(cfg.baseline_file)
        except ValueError as exc:
            result.errors.append(str(exc))
            return result

    resolved_root = target_path.resolve() if target_path.is_dir() else target_path.resolve().parent
    files = discover_files(
        target_path,
        scan_all_files=cfg.scan_all_files,
        exclude_patterns=cfg.exclude_patterns,
    )
    if cfg.only_files is not None:
        allowed_resolved = {p.resolve() for p in cfg.only_files}
        files = [f for f in files if f.resolve() in allowed_resolved]

    for file_path in files:
        try:
            display_path = file_path.relative_to(resolved_root).as_posix()
        except ValueError:
            display_path = file_path.as_posix()

        try:
            size = file_path.stat().st_size
            if size > cfg.max_file_size_bytes:
                result.skipped_files.append(display_path)
                continue
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            result.errors.append(f"Failed to read {display_path}: {exc}")
            continue

        if _is_binary_bytes(raw_bytes[:4096]):
            result.skipped_files.append(display_path)
            continue

        content = raw_bytes.decode("utf-8", errors="replace")
        result.files_scanned.append(display_path)
        findings = scan_text(
            content,
            file_path=display_path,
            config=cfg,
            extra_scanners=extra_scanners,
        )
        result.findings.extend(findings)

    if baseline_fps:
        remaining, suppressed = filter_baselined(result.findings, baseline_fps)
        result.findings = remaining
        result.baselined_count = suppressed

    return result

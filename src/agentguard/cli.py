"""Command-line interface for AgentGuard."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from agentguard import __version__
from agentguard.baseline import save_baseline
from agentguard.config_loader import ConfigError, discover_project_config, load_project_config
from agentguard.fixer import fix_path
from agentguard.git_diff import GitDiffError, get_changed_files
from agentguard.models import ScanConfig, Severity
from agentguard.reporters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_terminal,
)
from agentguard.rules import ALL_RULES
from agentguard.scanner import scan_path

_DEFAULT_IGNORE_TEMPLATE = """# AgentGuard ignore patterns (glob syntax, one per line)
# Examples:
# examples/vulnerable_*
# tests/fixtures/**
"""


def _parse_severity(value: str) -> Severity:
    try:
        return Severity(value.strip().lower())
    except ValueError as exc:
        valid = ", ".join(s.value for s in Severity)
        raise argparse.ArgumentTypeError(
            f"Invalid severity '{value}'. Choose from: {valid}"
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description=(
            "Zero-dependency security scanner for MCP configs, AI agent skills, and rule files."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # `agentguard scan`
    scan_cmd = subparsers.add_parser(
        "scan",
        help="Scan a file or repository for AI agent & MCP security risks.",
    )
    scan_cmd.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory to scan (default: current directory).",
    )
    scan_cmd.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "sarif", "markdown", "html"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    scan_cmd.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write formatted report to a file instead of stdout.",
    )
    scan_cmd.add_argument(
        "--fail-on",
        type=_parse_severity,
        default=None,
        help="Exit with code 1 when findings at or above this severity exist (default: high).",
    )
    scan_cmd.add_argument(
        "--min-severity",
        type=_parse_severity,
        default=None,
        help="Only report findings at or above this severity (default: low).",
    )
    scan_cmd.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Ignore a specific rule ID (repeatable, e.g. --ignore-rule AG202).",
    )
    scan_cmd.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files/directories matching glob pattern (repeatable).",
    )
    scan_cmd.add_argument(
        "--all-files",
        action="store_true",
        help="Scan all text/config files instead of only known AI agent/MCP files.",
    )
    scan_cmd.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )
    scan_cmd.add_argument(
        "--rules-file",
        type=Path,
        default=None,
        metavar="PATH",
        help="Path to a custom JSON rule pack file.",
    )
    scan_cmd.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="PATH",
        help="Path to .agentguard.json project config file.",
    )
    scan_cmd.add_argument(
        "--baseline",
        type=Path,
        default=None,
        metavar="PATH",
        help="Suppress findings recorded in a baseline JSON file.",
    )
    scan_cmd.add_argument(
        "--write-baseline",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write current scan findings to a baseline JSON file.",
    )
    scan_cmd.add_argument(
        "--staged",
        action="store_true",
        help="Scan only git-staged files under target directory.",
    )
    scan_cmd.add_argument(
        "--diff",
        type=str,
        default=None,
        metavar="BASE",
        help="Scan only files changed relative to git ref BASE (e.g. origin/main).",
    )

    # `agentguard fix`
    fix_cmd = subparsers.add_parser(
        "fix",
        help="Strip stealth Unicode characters and optionally pin unpinned MCP packages.",
    )
    fix_cmd.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory to sanitize (default: current directory).",
    )
    fix_cmd.add_argument(
        "--dry-run",
        action="store_true",
        help="Report changes without modifying files.",
    )
    fix_cmd.add_argument(
        "--pin-mcp",
        action="store_true",
        help="Pin unpinned npx/uvx/bunx MCP packages to their latest registry versions.",
    )
    fix_cmd.add_argument(
        "--all-files",
        action="store_true",
        help="Sanitize all text/config files instead of only known AI agent/MCP files.",
    )
    fix_cmd.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files/directories matching glob pattern (repeatable).",
    )

    # `agentguard rules`
    rules_cmd = subparsers.add_parser(
        "rules",
        help="List all built-in security rules and metadata.",
    )
    rules_cmd.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json"),
        default="terminal",
        help="Output format (default: terminal).",
    )

    # `agentguard init`
    init_cmd = subparsers.add_parser(
        "init",
        help="Create a starter .agentguardignore file in the target directory.",
    )
    init_cmd.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory where .agentguardignore should be created (default: current directory).",
    )
    init_cmd.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing .agentguardignore if present.",
    )

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    file_cfg: dict[str, object] = {}
    cfg_path = args.config or discover_project_config(Path(args.path))
    if cfg_path is not None:
        try:
            file_cfg = load_project_config(cfg_path)
        except ConfigError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    fail_on_cfg = file_cfg.get("fail_on")
    fail_on = (
        args.fail_on
        if args.fail_on is not None
        else (fail_on_cfg if isinstance(fail_on_cfg, Severity) else Severity.HIGH)
    )
    min_sev_cfg = file_cfg.get("min_severity")
    min_severity = (
        args.min_severity
        if args.min_severity is not None
        else (min_sev_cfg if isinstance(min_sev_cfg, Severity) else Severity.LOW)
    )

    cfg_ignore = file_cfg.get("ignore_rules")
    ignore_rules: set[str] = set(cfg_ignore) if isinstance(cfg_ignore, set) else set()
    ignore_rules.update(r.strip().upper() for r in args.ignore_rule if r.strip())

    cfg_exclude = file_cfg.get("exclude_patterns")
    exclude_patterns: list[str] = list(cfg_exclude) if isinstance(cfg_exclude, list) else []
    exclude_patterns.extend(args.exclude)

    scan_all = bool(args.all_files or file_cfg.get("scan_all_files", False))

    cfg_rules_file = file_cfg.get("custom_rules_file")
    rules_file = (
        args.rules_file
        if args.rules_file is not None
        else (cfg_rules_file if isinstance(cfg_rules_file, Path) else None)
    )

    cfg_baseline = file_cfg.get("baseline_file")
    baseline_file = (
        args.baseline
        if args.baseline is not None
        else (cfg_baseline if isinstance(cfg_baseline, Path) else None)
    )

    only_files: set[Path] | None = None
    if args.staged or args.diff:
        repo_root = Path(args.path)
        if repo_root.is_file():
            repo_root = repo_root.parent
        try:
            changed = get_changed_files(
                repo_root,
                staged=bool(args.staged),
                diff_base=args.diff,
            )
            only_files = set(changed)
        except GitDiffError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    config = ScanConfig(
        fail_on=fail_on,
        min_severity=min_severity,
        ignore_rules=ignore_rules,
        exclude_patterns=exclude_patterns,
        scan_all_files=scan_all,
        custom_rules_file=rules_file,
        baseline_file=baseline_file,
        only_files=only_files,
    )
    result = scan_path(args.path, config=config)

    if args.format == "json":
        rendered = format_json(result)
    elif args.format == "sarif":
        rendered = format_sarif(result)
    elif args.format == "markdown":
        rendered = format_markdown(result)
    elif args.format == "html":
        rendered = format_html(result)
    else:
        rendered = format_terminal(result, no_color=args.no_color)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if result.errors and not result.files_scanned:
        return 2

    if args.write_baseline is not None:
        save_baseline(result, args.write_baseline)
        return 0

    return 1 if result.should_fail(config.fail_on) else 0


def _cmd_fix(args: argparse.Namespace) -> int:
    result = fix_path(
        args.path,
        dry_run=args.dry_run,
        pin_mcp=args.pin_mcp,
        scan_all_files=args.all_files,
        exclude_patterns=list(args.exclude),
    )
    if result.errors:
        for err in result.errors:
            print(f"Error: {err}", file=sys.stderr)
        if not result.files_checked:
            return 2

    mode_label = "Would sanitize" if result.dry_run else "Sanitized"
    pin_label = "Would pin" if result.dry_run else "Pinned"
    print(f"AgentGuard fix — checked {result.files_checked} file(s)")
    if not result.fixed and not result.pinned:
        print("No stealth Unicode characters or unpinned MCP packages found.")
        return 0

    for entry in result.fixed:
        print(f"  {mode_label} {entry.file_path} (removed {entry.removed_chars} char(s))")
    for pin in result.pinned:
        print(
            f"  {pin_label} {pin.file_path} [{pin.server_name}]: "
            f"{pin.old_pkg} -> {pin.new_pkg}"
        )
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in ALL_RULES], indent=2))
        return 0

    print(f"AgentGuard built-in rules ({len(ALL_RULES)} total):\n")
    for rule in ALL_RULES:
        tags = [t for t in (rule.cwe, rule.owasp_llm) if t]
        tag_str = f" ({', '.join(tags)})" if tags else ""
        print(f"  {rule.rule_id}  [{rule.severity.value.upper():8}]  {rule.title}{tag_str}")
        print(f"          {rule.description}")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    target_dir = Path(args.path)
    if not target_dir.is_dir():
        print(f"Error: directory does not exist: {target_dir}", file=sys.stderr)
        return 2
    ignore_path = target_dir / ".agentguardignore"
    if ignore_path.exists() and not args.force:
        print(f"{ignore_path} already exists (use --force to overwrite).", file=sys.stderr)
        return 1
    ignore_path.write_text(_DEFAULT_IGNORE_TEMPLATE, encoding="utf-8")
    print(f"Created {ignore_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "fix":
        return _cmd_fix(args)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "init":
        return _cmd_init(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

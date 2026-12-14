"""Command-line interface for AgentGuard."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from agentguard import __version__
from agentguard.fixer import fix_path
from agentguard.models import ScanConfig, Severity
from agentguard.reporters import format_json, format_markdown, format_sarif, format_terminal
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
        choices=("terminal", "json", "sarif", "markdown"),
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
        default=Severity.HIGH,
        help="Exit with code 1 when findings at or above this severity exist (default: high).",
    )
    scan_cmd.add_argument(
        "--min-severity",
        type=_parse_severity,
        default=Severity.LOW,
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

    # `agentguard fix`
    fix_cmd = subparsers.add_parser(
        "fix",
        help="Strip invisible stealth Unicode characters from agent & MCP files.",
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
        help="Report files that would be modified without writing changes.",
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
    config = ScanConfig(
        fail_on=args.fail_on,
        min_severity=args.min_severity,
        ignore_rules={r.strip().upper() for r in args.ignore_rule if r.strip()},
        exclude_patterns=list(args.exclude),
        scan_all_files=args.all_files,
        custom_rules_file=args.rules_file,
    )
    result = scan_path(args.path, config=config)

    if args.format == "json":
        rendered = format_json(result)
    elif args.format == "sarif":
        rendered = format_sarif(result)
    elif args.format == "markdown":
        rendered = format_markdown(result)
    else:
        rendered = format_terminal(result, no_color=args.no_color)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if result.errors and not result.files_scanned:
        return 2
    return 1 if result.should_fail(config.fail_on) else 0


def _cmd_fix(args: argparse.Namespace) -> int:
    result = fix_path(
        args.path,
        dry_run=args.dry_run,
        scan_all_files=args.all_files,
        exclude_patterns=list(args.exclude),
    )
    if result.errors:
        for err in result.errors:
            print(f"Error: {err}", file=sys.stderr)
        if not result.files_checked:
            return 2

    mode_label = "Would sanitize" if result.dry_run else "Sanitized"
    print(f"AgentGuard fix — checked {result.files_checked} file(s)")
    if not result.fixed:
        print("No stealth Unicode characters found.")
        return 0

    for entry in result.fixed:
        print(f"  {mode_label} {entry.file_path} (removed {entry.removed_chars} char(s))")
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

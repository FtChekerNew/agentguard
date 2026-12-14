"""AgentGuard: Security scanner for MCP configs, AI skills, and agent rule files."""

from agentguard.baseline import finding_fingerprint, load_baseline, save_baseline
from agentguard.config_loader import ConfigError, load_project_config
from agentguard.custom_rules import CustomRuleError, load_custom_rules
from agentguard.fixer import (
    FixEntry,
    FixResult,
    PinEntry,
    fix_path,
    pin_mcp_packages,
    sanitize_unicode_stealth,
)
from agentguard.git_diff import GitDiffError, get_changed_files
from agentguard.models import Category, Finding, RuleMeta, ScanConfig, ScanResult, Severity
from agentguard.scanner import scan_path, scan_text

__all__ = [
    "__version__",
    "Category",
    "ConfigError",
    "CustomRuleError",
    "Finding",
    "FixEntry",
    "FixResult",
    "GitDiffError",
    "PinEntry",
    "RuleMeta",
    "ScanConfig",
    "ScanResult",
    "Severity",
    "finding_fingerprint",
    "fix_path",
    "get_changed_files",
    "load_baseline",
    "load_custom_rules",
    "load_project_config",
    "pin_mcp_packages",
    "sanitize_unicode_stealth",
    "save_baseline",
    "scan_path",
    "scan_text",
]

__version__ = "0.3.0"

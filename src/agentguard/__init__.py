"""AgentGuard: Security scanner for MCP configs, AI skills, and agent rule files."""

from agentguard.custom_rules import CustomRuleError, load_custom_rules
from agentguard.fixer import FixEntry, FixResult, fix_path, sanitize_unicode_stealth
from agentguard.models import Category, Finding, RuleMeta, ScanConfig, ScanResult, Severity
from agentguard.scanner import scan_path, scan_text

__all__ = [
    "__version__",
    "Category",
    "CustomRuleError",
    "Finding",
    "FixEntry",
    "FixResult",
    "RuleMeta",
    "ScanConfig",
    "ScanResult",
    "Severity",
    "fix_path",
    "load_custom_rules",
    "sanitize_unicode_stealth",
    "scan_path",
    "scan_text",
]

__version__ = "0.1.0"

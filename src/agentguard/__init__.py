"""AgentGuard: Security scanner for MCP configs, AI skills, and agent rule files."""

from agentguard.models import Category, Finding, RuleMeta, ScanConfig, ScanResult, Severity
from agentguard.scanner import scan_path, scan_text

__all__ = [
    "__version__",
    "Category",
    "Finding",
    "RuleMeta",
    "ScanConfig",
    "ScanResult",
    "Severity",
    "scan_path",
    "scan_text",
]

__version__ = "0.1.0"

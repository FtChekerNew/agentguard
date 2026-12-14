"""Registry of all built-in AgentGuard detection rules."""

from __future__ import annotations

from collections.abc import Callable

from agentguard.models import Finding, RuleMeta
from agentguard.rules import mcp_config, prompt_injection, secrets, unicode_stealth

RuleScanner = Callable[[str, str], list[Finding]]

ALL_RULES: tuple[RuleMeta, ...] = (
    *unicode_stealth.RULES,
    *prompt_injection.RULES,
    *mcp_config.RULES,
    *secrets.RULES,
)

RULES_BY_ID: dict[str, RuleMeta] = {rule.rule_id: rule for rule in ALL_RULES}

RULE_SCANNERS: tuple[RuleScanner, ...] = (
    unicode_stealth.scan_unicode_stealth,
    prompt_injection.scan_prompt_injection,
    mcp_config.scan_mcp_config,
    secrets.scan_secrets,
)

__all__ = ["ALL_RULES", "RULES_BY_ID", "RULE_SCANNERS", "RuleScanner"]

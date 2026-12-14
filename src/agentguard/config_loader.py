"""Project configuration loader for `.agentguard.json`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agentguard.models import Severity

PROJECT_CONFIG_FILENAME = ".agentguard.json"


class ConfigError(ValueError):
    """Raised when `.agentguard.json` contains invalid JSON or settings."""


def discover_project_config(target: Path) -> Path | None:
    """Locate `.agentguard.json` in `target` (if dir) or its parent directory."""
    resolved = target.resolve()
    base_dir = resolved if resolved.is_dir() else resolved.parent
    candidate = base_dir / PROJECT_CONFIG_FILENAME
    return candidate if candidate.is_file() else None


def _parse_severity_opt(value: Any, field_name: str) -> Severity:
    if not isinstance(value, str):
        raise ConfigError(f"Config '{field_name}' must be a string severity.")
    try:
        return Severity(value.strip().lower())
    except ValueError as exc:
        valid = ", ".join(s.value for s in Severity)
        raise ConfigError(
            f"Config '{field_name}' has invalid severity '{value}'. Choose from: {valid}"
        ) from exc


def load_project_config(path: str | Path) -> dict[str, Any]:
    """Load and validate an `.agentguard.json` project configuration file."""
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise ConfigError(f"Config file does not exist: {cfg_path}")

    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse config {cfg_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError("Project config must be a JSON object.")

    parsed: dict[str, Any] = {}
    base_dir = cfg_path.resolve().parent

    if "fail_on" in raw and raw["fail_on"] is not None:
        parsed["fail_on"] = _parse_severity_opt(raw["fail_on"], "fail_on")

    if "min_severity" in raw and raw["min_severity"] is not None:
        parsed["min_severity"] = _parse_severity_opt(raw["min_severity"], "min_severity")

    if "ignore_rules" in raw and raw["ignore_rules"] is not None:
        rules = raw["ignore_rules"]
        if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
            raise ConfigError("Config 'ignore_rules' must be a list of rule ID strings.")
        parsed["ignore_rules"] = {r.strip().upper() for r in rules if r.strip()}

    if "exclude_patterns" in raw and raw["exclude_patterns"] is not None:
        patterns = raw["exclude_patterns"]
        if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            raise ConfigError("Config 'exclude_patterns' must be a list of glob strings.")
        parsed["exclude_patterns"] = [p.strip() for p in patterns if p.strip()]

    if "scan_all_files" in raw and raw["scan_all_files"] is not None:
        if not isinstance(raw["scan_all_files"], bool):
            raise ConfigError("Config 'scan_all_files' must be a boolean.")
        parsed["scan_all_files"] = raw["scan_all_files"]

    for path_key in ("custom_rules_file", "baseline_file"):
        if path_key in raw and raw[path_key] is not None:
            val = raw[path_key]
            if not isinstance(val, str) or not val.strip():
                raise ConfigError(f"Config '{path_key}' must be a non-empty path string.")
            p = Path(val)
            parsed[path_key] = p if p.is_absolute() else (base_dir / p)

    return parsed

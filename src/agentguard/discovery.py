"""File discovery for AI agent configs, MCP manifests, skills, and rule files."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".nox",
        ".next",
        ".nuxt",
        "target",
    }
)

# Exact filenames (case-insensitive) that belong to AI agents / MCP / skills.
EXACT_AGENT_FILENAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "mcp_config.json",
        "mcp-config.json",
        "claude_desktop_config.json",
        "agents.md",
        "claude.md",
        "gemini.md",
        "skill.md",
        "plugin.json",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".roorules",
        "copilot-instructions.md",
        "codex.md",
    }
)

# Relative path glob patterns matching AI agent / MCP directories.
AGENT_PATH_GLOBS: tuple[str, ...] = (
    "*.mdc",
    "*/.cursor/rules/*",
    ".cursor/rules/*",
    "*/.cursor/mcp.json",
    ".cursor/mcp.json",
    "*/.vscode/mcp.json",
    ".vscode/mcp.json",
    "*/.windsurf/mcp_config.json",
    ".windsurf/mcp_config.json",
    "*/.windsurf/rules/*",
    ".windsurf/rules/*",
    "*/.claude/*",
    ".claude/*",
    "*/.claude-plugin/*",
    ".claude-plugin/*",
    "*/.gemini/skills/*",
    ".gemini/skills/*",
    "*/skills/*.md",
    "skills/*.md",
    "*/skills/*/*.md",
    "skills/*/*.md",
    "*/.github/copilot-instructions.md",
    ".github/copilot-instructions.md",
    "*/.github/instructions/*.md",
    ".github/instructions/*.md",
    "*/.codex/*",
    ".codex/*",
)

TEXT_EXTENSIONS_FOR_ALL_SCAN: frozenset[str] = frozenset(
    {
        ".json",
        ".jsonc",
        ".md",
        ".markdown",
        ".mdc",
        ".txt",
        ".yaml",
        ".yml",
        ".toml",
        ".rules",
    }
)


def is_mcp_config_file(path: Path) -> bool:
    """Return True if the file is likely an MCP JSON configuration file."""
    name = path.name.lower()
    if name in {
        "mcp.json",
        ".mcp.json",
        "mcp_config.json",
        "mcp-config.json",
        "claude_desktop_config.json",
        "plugin.json",
    }:
        return True
    return name.endswith(".json") and (
        "mcp" in name or "mcp" in path.parent.name.lower()
    )


def is_agent_file(path: Path, root: Path) -> bool:
    """Return True if path matches a known AI agent, skill, rule, or MCP file."""
    if path.name.lower() in EXACT_AGENT_FILENAMES:
        return True

    try:
        rel = path.relative_to(root).as_posix().lower()
    except ValueError:
        rel = path.as_posix().lower()

    if any(fnmatch.fnmatch(rel, pattern) for pattern in AGENT_PATH_GLOBS):
        return True

    return path.suffix.lower() == ".json" and "mcp" in path.name.lower()


def _matches_exclude(path: Path, root: Path, exclude_patterns: list[str]) -> bool:
    if not exclude_patterns:
        return False
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    name = path.name
    return any(
        fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat)
        for pat in exclude_patterns
    )


def load_ignore_patterns(root: Path) -> list[str]:
    """Load optional `.agentguardignore` glob patterns from root directory."""
    ignore_file = root / ".agentguardignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line)
    except OSError:
        return []
    return patterns


def discover_files(
    target: Path,
    *,
    scan_all_files: bool = False,
    exclude_patterns: list[str] | None = None,
) -> list[Path]:
    """Discover files to scan under `target` (single file or directory)."""
    resolved = target.resolve()
    if resolved.is_file():
        return [resolved]

    if not resolved.is_dir():
        return []

    combined_excludes = list(exclude_patterns or [])
    combined_excludes.extend(load_ignore_patterns(resolved))

    discovered: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved):
        # Prune ignored directories in-place for speed.
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in DEFAULT_IGNORED_DIRS
            and not _matches_exclude(Path(dirpath) / d, resolved, combined_excludes)
        )
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if file_path.is_symlink():
                try:
                    resolved_target = file_path.resolve(strict=True)
                except OSError:
                    continue
                if not resolved_target.is_relative_to(resolved):
                    continue
            if _matches_exclude(file_path, resolved, combined_excludes):
                continue
            if scan_all_files:
                if file_path.suffix.lower() in TEXT_EXTENSIONS_FOR_ALL_SCAN or is_agent_file(
                    file_path, resolved
                ):
                    discovered.append(file_path)
            elif is_agent_file(file_path, resolved):
                discovered.append(file_path)

    return discovered

"""Git diff helper for scanning only staged or changed files."""

from __future__ import annotations

import subprocess
from pathlib import Path


class GitDiffError(RuntimeError):
    """Raised when querying changed files via git fails."""


def get_changed_files(
    repo_root: Path,
    *,
    staged: bool = False,
    diff_base: str | None = None,
) -> list[Path]:
    """Return resolved Paths of added/copied/modified/renamed files in git."""
    resolved_root = repo_root.resolve()
    if staged:
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"]
    elif diff_base:
        cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{diff_base}...HEAD"]
    else:
        raise GitDiffError("Either 'staged' or 'diff_base' must be specified.")

    try:
        proc = subprocess.run(
            cmd,
            cwd=resolved_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise GitDiffError(f"Failed to run git: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise GitDiffError(f"git diff failed: {detail}")

    changed: list[Path] = []
    for raw_line in proc.stdout.splitlines():
        rel = raw_line.strip()
        if not rel:
            continue
        candidate = (resolved_root / rel).resolve()
        if candidate.is_file() and candidate.is_relative_to(resolved_root):
            changed.append(candidate)

    return changed

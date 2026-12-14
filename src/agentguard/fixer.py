"""Auto-fixer for stripping invisible stealth Unicode characters."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from agentguard.discovery import discover_files
from agentguard.rules.unicode_stealth import (
    BIDI_CONTROL_CHARS,
    TAG_BLOCK_END,
    TAG_BLOCK_START,
    ZERO_WIDTH_CHARS,
)


@dataclass(frozen=True)
class FixEntry:
    """Summary of sanitization applied to a single file."""

    file_path: str
    removed_chars: int


@dataclass
class FixResult:
    """Aggregated outcome of running stealth Unicode sanitization."""

    target: str
    files_checked: int = 0
    fixed: list[FixEntry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    dry_run: bool = False


def sanitize_unicode_stealth(content: str) -> tuple[str, int]:
    """Remove Bidi, zero-width, and Unicode Tag characters; preserve leading UTF-8 BOM."""
    out: list[str] = []
    removed = 0
    for idx, ch in enumerate(content):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            out.append(ch)
            continue
        if (
            cp in BIDI_CONTROL_CHARS
            or cp in ZERO_WIDTH_CHARS
            or TAG_BLOCK_START <= cp <= TAG_BLOCK_END
        ):
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def fix_path(
    target: str | Path,
    *,
    dry_run: bool = False,
    scan_all_files: bool = False,
    exclude_patterns: list[str] | None = None,
    max_file_size_bytes: int = 1_048_576,
) -> FixResult:
    """Discover target files and strip stealth Unicode characters."""
    target_path = Path(target)
    result = FixResult(target=str(target_path), dry_run=dry_run)

    if not target_path.exists():
        result.errors.append(f"Target path does not exist: {target_path}")
        return result

    resolved_root = target_path.resolve() if target_path.is_dir() else target_path.resolve().parent
    files = discover_files(
        target_path,
        scan_all_files=scan_all_files,
        exclude_patterns=exclude_patterns,
    )

    for file_path in files:
        try:
            display_path = file_path.relative_to(resolved_root).as_posix()
        except ValueError:
            display_path = file_path.as_posix()

        try:
            if file_path.stat().st_size > max_file_size_bytes:
                continue
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            result.errors.append(f"Failed to read {display_path}: {exc}")
            continue

        if b"\x00" in raw_bytes[:4096]:
            continue

        result.files_checked += 1
        content = raw_bytes.decode("utf-8", errors="replace")
        cleaned, removed = sanitize_unicode_stealth(content)
        if removed > 0:
            if not dry_run:
                try:
                    file_path.write_text(cleaned, encoding="utf-8")
                except OSError as exc:
                    result.errors.append(f"Failed to write {display_path}: {exc}")
                    continue
            result.fixed.append(FixEntry(file_path=display_path, removed_chars=removed))

    return result

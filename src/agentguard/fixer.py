"""Auto-fixer for stealth Unicode sanitization and MCP package pinning."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from agentguard.discovery import discover_files, is_mcp_config_file
from agentguard.rules.mcp_config import (
    _extract_mcp_servers,
    _extract_package_arg,
    _is_pinned_package,
)
from agentguard.rules.unicode_stealth import (
    BIDI_CONTROL_CHARS,
    TAG_BLOCK_END,
    TAG_BLOCK_START,
    ZERO_WIDTH_CHARS,
)

_SAFE_PKG_NAME_RE = re.compile(r"^(@[A-Za-z0-9._\-]+/)?[A-Za-z0-9._\-]+$")
_VALID_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+(?:\.[0-9A-Za-z.\-]+)?$")


@dataclass(frozen=True)
class FixEntry:
    """Summary of Unicode sanitization applied to a single file."""

    file_path: str
    removed_chars: int


@dataclass(frozen=True)
class PinEntry:
    """Summary of an MCP package pinned to an explicit version."""

    file_path: str
    server_name: str
    old_pkg: str
    new_pkg: str


@dataclass
class FixResult:
    """Aggregated outcome of running stealth Unicode sanitization and MCP pinning."""

    target: str
    files_checked: int = 0
    fixed: list[FixEntry] = field(default_factory=list)
    pinned: list[PinEntry] = field(default_factory=list)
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


def resolve_latest_package_version(
    command: str,
    pkg: str,
    *,
    timeout: float = 5.0,
) -> str | None:
    """Query npm or PyPI registry for the latest stable version of `pkg`."""
    if not _SAFE_PKG_NAME_RE.match(pkg):
        return None
    cmd_base = Path(command).name.lower()
    is_uvx = cmd_base.startswith("uvx")

    if is_uvx:
        url = f"https://pypi.org/pypi/{quote(pkg, safe='')}/json"
    else:
        url = f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest"

    req = Request(url, headers={"User-Agent": "agentguard-audit", "Accept": "application/json"})
    try:
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310
            payload = json.loads(resp.read(262_144).decode("utf-8", errors="replace"))
    except (OSError, URLError, ValueError):
        return None

    if not isinstance(payload, dict):
        return None
    if is_uvx:
        info = payload.get("info")
        version = info.get("version") if isinstance(info, dict) else None
        if isinstance(version, str) and _VALID_VERSION_RE.match(version):
            return f"{pkg}=={version}"
    else:
        version = payload.get("version")
        if isinstance(version, str) and _VALID_VERSION_RE.match(version):
            return f"{pkg}@{version}"
    return None


def pin_mcp_packages(
    content: str,
    *,
    resolver: Callable[[str, str], str | None] | None = None,
) -> tuple[str, list[tuple[str, str, str]]]:
    """Pin unpinned npx/uvx/bunx packages in MCP JSON; return (new_content, pinned)."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content, []

    servers = _extract_mcp_servers(data)
    if not servers:
        return content, []

    resolve_fn = resolver or resolve_latest_package_version
    pinned_items: list[tuple[str, str, str]] = []

    for server_name, cfg in servers.items():
        command = cfg.get("command")
        raw_args = cfg.get("args")
        if not isinstance(command, str) or not isinstance(raw_args, list):
            continue
        str_args = [str(a) for a in raw_args]
        pkg = _extract_package_arg(command, str_args)
        if not pkg or _is_pinned_package(command, pkg):
            continue
        pinned_spec = resolve_fn(command, pkg)
        if not pinned_spec or pinned_spec == pkg:
            continue
        for idx, arg_val in enumerate(raw_args):
            if str(arg_val) == pkg:
                raw_args[idx] = pinned_spec
                pinned_items.append((server_name, pkg, pinned_spec))
                break

    if not pinned_items:
        return content, []

    return json.dumps(data, indent=2, ensure_ascii=False) + "\n", pinned_items


def fix_path(
    target: str | Path,
    *,
    dry_run: bool = False,
    pin_mcp: bool = False,
    scan_all_files: bool = False,
    exclude_patterns: list[str] | None = None,
    max_file_size_bytes: int = 1_048_576,
    package_resolver: Callable[[str, str], str | None] | None = None,
) -> FixResult:
    """Discover target files, strip stealth Unicode, and optionally pin MCP packages."""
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
        modified = removed > 0
        new_pins: list[tuple[str, str, str]] = []

        if pin_mcp and (
            file_path.suffix.lower() in {".json", ".jsonc"} or is_mcp_config_file(file_path)
        ):
            cleaned, new_pins = pin_mcp_packages(cleaned, resolver=package_resolver)
            if new_pins:
                modified = True

        if modified:
            if not dry_run:
                try:
                    file_path.write_text(cleaned, encoding="utf-8")
                except OSError as exc:
                    result.errors.append(f"Failed to write {display_path}: {exc}")
                    continue
            if removed > 0:
                result.fixed.append(FixEntry(file_path=display_path, removed_chars=removed))
            for server_name, old_pkg, new_pkg in new_pins:
                result.pinned.append(
                    PinEntry(
                        file_path=display_path,
                        server_name=server_name,
                        old_pkg=old_pkg,
                        new_pkg=new_pkg,
                    )
                )

    return result

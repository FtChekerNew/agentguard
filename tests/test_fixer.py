"""Unit tests for stealth Unicode auto-fixer and MCP package pinning."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from agentguard.cli import main
from agentguard.fixer import fix_path, pin_mcp_packages, sanitize_unicode_stealth
from agentguard.rules.mcp_config import scan_mcp_config
from agentguard.scanner import scan_path


class TestFixer(unittest.TestCase):
    def test_sanitize_removes_stealth_chars_and_preserves_bom_and_cyrillic(self) -> None:
        tag_payload = "".join(chr(0xE0000 + ord(c)) for c in "hidden")
        raw = f"\ufeff# Правила\nSafe \u202e text\u200b here{tag_payload}\n"
        cleaned, removed = sanitize_unicode_stealth(raw)

        self.assertEqual(removed, 2 + len("hidden"))
        self.assertTrue(cleaned.startswith("\ufeff# Правила\n"))
        self.assertEqual(cleaned, "\ufeff# Правила\nSafe  text here\n")

    def test_fix_path_dry_run_and_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill = root / "SKILL.md"
            skill.write_text("Clean\u200b rule\u202e text\n", encoding="utf-8")

            dry = fix_path(root, dry_run=True)
            self.assertEqual(dry.files_checked, 1)
            self.assertEqual(len(dry.fixed), 1)
            self.assertEqual(dry.fixed[0].removed_chars, 2)
            self.assertIn("\u200b", skill.read_text(encoding="utf-8"))

            applied = fix_path(root, dry_run=False)
            self.assertEqual(len(applied.fixed), 1)
            self.assertEqual(skill.read_text(encoding="utf-8"), "Clean rule text\n")

            rescan = scan_path(root)
            self.assertEqual(rescan.findings, [])

    def test_cli_fix_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agents_md = root / "AGENTS.md"
            agents_md.write_text("Test\u200b\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["fix", str(root)])
            self.assertEqual(code, 0)
            self.assertIn("Sanitized AGENTS.md", buf.getvalue())
            self.assertEqual(agents_md.read_text(encoding="utf-8"), "Test\n")

    def test_pin_mcp_packages_and_fix_path_with_mock_resolver(self) -> None:
        raw_cfg = json.dumps(
            {
                "mcpServers": {
                    "fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "./src"],
                    },
                    "pg": {
                        "command": "uvx",
                        "args": ["mcp-server-postgres"],
                    },
                }
            },
            indent=2,
        )

        def fake_resolver(command: str, pkg: str) -> str | None:
            if command == "npx":
                return f"{pkg}@0.6.2"
            if command == "uvx":
                return f"{pkg}==0.1.9"
            return None

        pinned_text, pins = pin_mcp_packages(raw_cfg, resolver=fake_resolver)
        self.assertEqual(len(pins), 2)
        self.assertIn("@modelcontextprotocol/server-filesystem@0.6.2", pinned_text)
        self.assertIn("mcp-server-postgres==0.1.9", pinned_text)
        self.assertEqual(scan_mcp_config(pinned_text, "mcp.json"), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mcp = root / "mcp.json"
            mcp.write_text(raw_cfg, encoding="utf-8")

            dry = fix_path(root, dry_run=True, pin_mcp=True, package_resolver=fake_resolver)
            self.assertEqual(len(dry.pinned), 2)
            self.assertNotIn("0.6.2", mcp.read_text(encoding="utf-8"))

            with patch(
                "agentguard.fixer.resolve_latest_package_version",
                side_effect=fake_resolver,
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = main(["fix", str(root), "--pin-mcp"])
            self.assertEqual(code, 0)
            self.assertIn("Pinned mcp.json", buf.getvalue())
            self.assertIn("@modelcontextprotocol/server-filesystem@0.6.2", mcp.read_text("utf-8"))


if __name__ == "__main__":
    unittest.main()

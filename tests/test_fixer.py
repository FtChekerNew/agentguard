"""Unit tests for stealth Unicode auto-fixer (`fixer.py` and `agentguard fix`)."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agentguard.cli import main
from agentguard.fixer import fix_path, sanitize_unicode_stealth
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


if __name__ == "__main__":
    unittest.main()

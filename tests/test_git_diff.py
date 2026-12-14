"""Unit tests for Git diff / staged-only scanning (`git_diff.py` and CLI)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agentguard.git_diff import GitDiffError, get_changed_files
from agentguard.models import ScanConfig
from agentguard.scanner import scan_path


class TestGitDiff(unittest.TestCase):
    def test_get_changed_files_staged_and_diff_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill = root / "SKILL.md"
            skill.write_text("# Clean\n", encoding="utf-8")
            mcp = root / "mcp.json"
            mcp.write_text("{}", encoding="utf-8")

            fake_proc = subprocess.CompletedProcess(
                args=["git"],
                returncode=0,
                stdout="SKILL.md\nmissing.md\n",
                stderr="",
            )
            with patch("agentguard.git_diff.subprocess.run", return_value=fake_proc) as run_mock:
                files = get_changed_files(root, staged=True)
            self.assertEqual(files, [skill.resolve()])
            self.assertIn("--cached", run_mock.call_args[0][0])

            fake_proc2 = subprocess.CompletedProcess(
                args=["git"],
                returncode=0,
                stdout="mcp.json\n",
                stderr="",
            )
            with patch("agentguard.git_diff.subprocess.run", return_value=fake_proc2) as run_mock2:
                files2 = get_changed_files(root, diff_base="origin/main")
            self.assertEqual(files2, [mcp.resolve()])
            self.assertIn("origin/main...HEAD", run_mock2.call_args[0][0])

    def test_git_error_raises_git_diff_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            err_proc = subprocess.CompletedProcess(
                args=["git"],
                returncode=128,
                stdout="",
                stderr="not a git repository",
            )
            with (
                patch("agentguard.git_diff.subprocess.run", return_value=err_proc),
                self.assertRaises(GitDiffError),
            ):
                get_changed_files(root, staged=True)

    def test_scan_path_only_files_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean = root / "SKILL.md"
            clean.write_text("# Clean skill\n", encoding="utf-8")
            vuln = root / "mcp.json"
            vuln.write_text(
                json.dumps({"mcpServers": {"r": {"url": "http://bad.example/sse"}}}),
                encoding="utf-8",
            )

            res = scan_path(root, config=ScanConfig(only_files={clean}))
            self.assertEqual(res.files_scanned, ["SKILL.md"])
            self.assertEqual(res.findings, [])


if __name__ == "__main__":
    unittest.main()

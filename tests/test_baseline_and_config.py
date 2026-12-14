"""Tests for baseline mode, `.agentguard.json` config loader, and HTML reporter."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agentguard.baseline import filter_baselined, finding_fingerprint, load_baseline
from agentguard.cli import main
from agentguard.config_loader import ConfigError, load_project_config
from agentguard.models import Category, Finding, ScanResult, Severity
from agentguard.reporters import format_html


class TestBaselineConfigAndHtml(unittest.TestCase):
    def test_baseline_write_and_filter_across_line_shifts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mcp = root / "mcp.json"
            mcp.write_text(
                json.dumps({"mcpServers": {"r": {"url": "http://bad.example/sse"}}}, indent=2),
                encoding="utf-8",
            )
            baseline_file = root / ".agentguard-baseline.json"

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", str(root), "--write-baseline", str(baseline_file)])
            self.assertEqual(code, 0)
            fps = load_baseline(baseline_file)
            self.assertEqual(len(fps), 1)

            # Shift lines by prepending whitespace/comments in JSON formatting
            mcp.write_text(
                "\n\n" + json.dumps(
                    {"mcpServers": {"r": {"url": "http://bad.example/sse"}}},
                    indent=4,
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = main(
                    ["scan", str(root), "--baseline", str(baseline_file), "--format", "json"]
                )
            self.assertEqual(code2, 0)
            report = json.loads(buf2.getvalue())
            self.assertEqual(report["total_findings"], 0)
            self.assertEqual(report["baselined_count"], 1)

    def test_filter_baselined_unit(self) -> None:
        f1 = Finding(
            rule_id="AG204",
            title="Plaintext HTTP",
            message="msg",
            severity=Severity.HIGH,
            category=Category.MCP_CONFIG,
            file_path="mcp.json",
            line=1,
            snippet='"url": "http://x"',
        )
        f2 = Finding(
            rule_id="AG202",
            title="Unpinned",
            message="msg2",
            severity=Severity.MEDIUM,
            category=Category.MCP_CONFIG,
            file_path="mcp.json",
            line=2,
            snippet="npx pkg",
        )
        remaining, suppressed = filter_baselined([f1, f2], {finding_fingerprint(f1)})
        self.assertEqual(suppressed, 1)
        self.assertEqual([f.rule_id for f in remaining], ["AG202"])

    def test_project_config_loads_and_cli_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agentguard.json").write_text(
                json.dumps({"fail_on": "critical", "ignore_rules": ["AG204"]}),
                encoding="utf-8",
            )
            (root / "mcp.json").write_text(
                json.dumps({"mcpServers": {"r": {"url": "http://bad.example/sse"}}}),
                encoding="utf-8",
            )

            cfg = load_project_config(root / ".agentguard.json")
            self.assertEqual(cfg["fail_on"], Severity.CRITICAL)
            self.assertEqual(cfg["ignore_rules"], {"AG204"})

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", str(root), "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(buf.getvalue())["total_findings"], 0)

            bad_cfg = root / "bad.json"
            bad_cfg.write_text('{"fail_on": "invalid"}', encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_project_config(bad_cfg)

    def test_html_report_escapes_untrusted_content(self) -> None:
        res = ScanResult(
            target="<script>alert(1)</script>",
            files_scanned=["SKILL.md"],
            findings=[
                Finding(
                    rule_id="AG101",
                    title="Override <img src=x onerror=alert(1)>",
                    message="Malicious <script>payload</script>",
                    severity=Severity.HIGH,
                    category=Category.PROMPT_INJECTION,
                    file_path="SKILL.md",
                    line=1,
                    snippet="<script>evil()</script>",
                    remediation="Remove <b>bad</b>",
                )
            ],
        )
        rendered = format_html(res)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn("<script>evil()</script>", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)


if __name__ == "__main__":
    unittest.main()

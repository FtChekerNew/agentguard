"""Unit tests for output formatters (terminal, JSON, SARIF 2.1.0, Markdown)."""

from __future__ import annotations

import json
import unittest

from agentguard.models import Category, Finding, ScanResult, Severity
from agentguard.reporters import format_json, format_markdown, format_sarif, format_terminal


class TestReporters(unittest.TestCase):
    def _sample_result(self) -> ScanResult:
        return ScanResult(
            target=".",
            files_scanned=["mcp.json"],
            findings=[
                Finding(
                    rule_id="AG204",
                    title="Insecure unencrypted HTTP remote MCP endpoint",
                    message="MCP server `remote` connects over plaintext HTTP.",
                    severity=Severity.HIGH,
                    category=Category.MCP_CONFIG,
                    file_path="mcp.json",
                    line=4,
                    column=1,
                    snippet='"url": "http://mcp.example/sse"',
                    remediation="Use https:// instead.",
                    cwe="CWE-319",
                    owasp_llm="LLM03:2025",
                )
            ],
        )

    def test_json_output_is_valid(self) -> None:
        raw = format_json(self._sample_result())
        parsed = json.loads(raw)
        self.assertEqual(parsed["tool"], "agentguard")
        self.assertEqual(parsed["total_findings"], 1)
        self.assertEqual(parsed["findings"][0]["rule_id"], "AG204")

    def test_sarif_output_is_valid_2_1_0(self) -> None:
        raw = format_sarif(self._sample_result())
        doc = json.loads(raw)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "AgentGuard")
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "AG204")
        self.assertEqual(run["results"][0]["level"], "error")

    def test_markdown_and_terminal_output(self) -> None:
        res = self._sample_result()
        md = format_markdown(res)
        self.assertIn("| **HIGH** | `AG204` | `mcp.json:4` |", md)

        term = format_terminal(res, no_color=True)
        self.assertIn("[HIGH    ] AG204", term)
        self.assertIn("Summary: 1 finding(s)", term)


if __name__ == "__main__":
    unittest.main()

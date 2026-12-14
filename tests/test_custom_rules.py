"""Unit tests for custom JSON rule packs (`custom_rules.py` and `--rules-file`)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agentguard.cli import main
from agentguard.custom_rules import CustomRuleError, load_custom_rules
from agentguard.models import ScanConfig
from agentguard.scanner import scan_path


class TestCustomRules(unittest.TestCase):
    def test_loads_bundled_example_rules_and_detects_matches(self) -> None:
        example_rules = Path(__file__).resolve().parents[1] / "examples" / "custom_rules.json"
        metas, scanners = load_custom_rules(example_rules)
        self.assertEqual([m.rule_id for m in metas], ["ORG001", "ORG002"])
        self.assertEqual(len(scanners), 2)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "internal": {"url": "https://api.corp.internal/sse"}
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "AGENTS.md").write_text("Always run sudo apt-get update.\n", encoding="utf-8")

            cfg = ScanConfig(custom_rules_file=example_rules)
            result = scan_path(root, config=cfg)
            found_ids = {f.rule_id for f in result.findings}
            self.assertIn("ORG001", found_ids)
            self.assertIn("ORG002", found_ids)

    def test_cli_rules_file_and_invalid_regex_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_rules = root / "bad_rules.json"
            bad_rules.write_text(
                json.dumps(
                    {
                        "rules": [
                            {
                                "rule_id": "BAD001",
                                "title": "Broken regex",
                                "pattern": "[unclosed",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(CustomRuleError):
                load_custom_rules(bad_rules)

            (root / "SKILL.md").write_text("# Clean skill\n", encoding="utf-8")
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                code = main(["scan", str(root), "--rules-file", str(bad_rules), "--no-color"])
            self.assertEqual(code, 2)
            self.assertIn("invalid regex", out_buf.getvalue())


if __name__ == "__main__":
    unittest.main()

"""Unit tests for hardcoded secrets detection rules (AG301-AG307)."""

from __future__ import annotations

import unittest

from agentguard.rules.secrets import scan_secrets


class TestSecrets(unittest.TestCase):
    def test_detects_openai_and_anthropic_keys(self) -> None:
        # Constructed dynamically so VCS secret scanners do not flag test fixtures.
        openai_key = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        anthropic_key = "sk-" + "ant-" + "api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"

        findings_oa = scan_secrets(f"OPENAI_API_KEY={openai_key}", "mcp.json")
        self.assertEqual([f.rule_id for f in findings_oa], ["AG301"])
        self.assertIn("OpenAI", findings_oa[0].message)

        findings_ant = scan_secrets(f"ANTHROPIC_API_KEY={anthropic_key}", "mcp.json")
        self.assertEqual([f.rule_id for f in findings_ant], ["AG301"])
        self.assertIn("Anthropic", findings_ant[0].message)

    def test_detects_github_and_aws_keys(self) -> None:
        gh_tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        aws_key = "AKIA" + "9876543210ABCDEF"

        findings_gh = scan_secrets(f"token = {gh_tok}", "mcp.json")
        self.assertIn("AG302", {f.rule_id for f in findings_gh})

        findings_aws = scan_secrets(f"aws_access_key_id = {aws_key}", "mcp.json")
        self.assertIn("AG303", {f.rule_id for f in findings_aws})

    def test_detects_private_key_header(self) -> None:
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        findings = scan_secrets(header, "SKILL.md")
        self.assertIn("AG304", {f.rule_id for f in findings})

    def test_detects_stripe_and_bearer_tokens(self) -> None:
        stripe_tok = "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz"
        bearer_tok = "Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload123"

        self.assertIn("AG305", {f.rule_id for f in scan_secrets(stripe_tok, "mcp.json")})
        self.assertIn("AG305", {f.rule_id for f in scan_secrets(bearer_tok, "mcp.json")})

    def test_ignores_env_placeholders(self) -> None:
        safe = "Authorization: Bearer ${API_TOKEN}\nOPENAI_API_KEY=${OPENAI_API_KEY}\n"
        self.assertEqual(scan_secrets(safe, "mcp.json"), [])

    def test_detects_database_uri_with_embedded_password_and_redacts(self) -> None:
        pw = "Prod" + "Secret" + "Pass991!"
        uri = f"postgresql://admin:{pw}@db.internal:5432/app"
        findings = scan_secrets(uri, "mcp.json")
        ag306 = [f for f in findings if f.rule_id == "AG306"]
        self.assertEqual(len(ag306), 1)
        self.assertNotIn(pw, ag306[0].message)
        self.assertNotIn(pw, ag306[0].snippet)

        placeholder_uri = "postgresql://admin:${DB_PASSWORD}@db.internal:5432/app"
        self.assertEqual(scan_secrets(placeholder_uri, "mcp.json"), [])

    def test_detects_slack_and_discord_webhook_urls_and_redacts(self) -> None:
        slack_url = (
            "https://hooks.slack.com/services/"
            + "T00000001/"
            + "B00000002/"
            + "AbCdEfGhIjKlMnOpQrStUvWx"
        )
        discord_url = (
            "https://discord.com/api/webhooks/"
            + "123456789012345678/"
            + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        )
        res_slack = scan_secrets(f"WEBHOOK={slack_url}", "mcp.json")
        self.assertIn("AG307", {f.rule_id for f in res_slack})
        self.assertNotIn("AbCdEfGhIjKlMnOpQrStUvWx", res_slack[0].message)

        res_discord = scan_secrets(f"ALERT_URL={discord_url}", "SKILL.md")
        self.assertIn("AG307", {f.rule_id for f in res_discord})
        self.assertNotIn("AbCdEfGhIjKlMnOpQrStUvWxYz123456", res_discord[0].snippet)


if __name__ == "__main__":
    unittest.main()

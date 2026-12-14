"""Detection rules for hardcoded API keys, tokens, and private keys (AG301-AG307)."""

from __future__ import annotations

import re

from agentguard.models import Category, Finding, RuleMeta, Severity

RULES: tuple[RuleMeta, ...] = (
    RuleMeta(
        rule_id="AG301",
        title="AI provider API key leaked",
        description="Detects hardcoded OpenAI, Anthropic, or Google AI API keys.",
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation=(
            "Revoke and rotate the leaked key immediately, and load it from environment variables."
        ),
    ),
    RuleMeta(
        rule_id="AG302",
        title="GitHub personal access token leaked",
        description=(
            "Detects hardcoded GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`)."
        ),
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation=(
            "Revoke the GitHub token immediately and inject credentials via secrets/env vars."
        ),
    ),
    RuleMeta(
        rule_id="AG303",
        title="AWS Access Key ID leaked",
        description="Detects hardcoded AWS Access Key IDs (`AKIA...` / `ASIA...`).",
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation="Rotate the AWS credentials and use IAM roles or environment variables.",
    ),
    RuleMeta(
        rule_id="AG304",
        title="Private cryptographic key embedded in file",
        description="Detects PEM-encoded RSA, EC, OpenSSH, or PGP private key headers.",
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        cwe="CWE-321",
        owasp_llm="LLM02:2025",
        remediation=(
            "Remove private key material from the repository and rotate the compromised key."
        ),
    ),
    RuleMeta(
        rule_id="AG305",
        title="Hardcoded Bearer token or Slack/Stripe secret",
        description=(
            "Detects hardcoded Stripe live keys, Slack tokens, or Bearer tokens in configs/rules."
        ),
        severity=Severity.HIGH,
        category=Category.SECRETS,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation="Move tokens to a secret store or environment variable references.",
    ),
    RuleMeta(
        rule_id="AG306",
        title="Database or broker URI with embedded password",
        description=(
            "Detects PostgreSQL, MySQL, MongoDB, Redis, or AMQP connection strings containing "
            "literal embedded credentials."
        ),
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation=(
            "Remove inline passwords from connection URIs and use environment variable references."
        ),
    ),
    RuleMeta(
        rule_id="AG307",
        title="Webhook secret URL or cloud service account leaked",
        description=(
            "Detects hardcoded Slack/Discord incoming webhook URLs or GCP service account "
            "private key identifiers embedded in configs or agent rules."
        ),
        severity=Severity.HIGH,
        category=Category.SECRETS,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation=(
            "Revoke the exposed webhook URL or service account key and load via env vars."
        ),
    ),
)

_META_BY_ID = {r.rule_id: r for r in RULES}

_SECRET_SPECS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "AG301",
        "Anthropic API key",
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b"),
    ),
    (
        "AG301",
        "OpenAI API key",
        re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}\b"),
    ),
    (
        "AG301",
        "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ),
    (
        "AG302",
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    (
        "AG303",
        "AWS Access Key ID",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "AG304",
        "Private key block",
        re.compile(r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "AG305",
        "Stripe secret key",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
    ),
    (
        "AG305",
        "Slack token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,}\b"),
    ),
    (
        "AG305",
        "Hardcoded Authorization Bearer token",
        re.compile(
            r"Bearer\s+(?!\$\{?|\<|YOUR_|REPLACE_|TOKEN|EXAMPLE)[A-Za-z0-9._\-]{24,}"
        ),
    ),
    (
        "AG307",
        "Slack incoming webhook URL",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"
        ),
    ),
    (
        "AG307",
        "Discord webhook URL",
        re.compile(
            r"https://discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_\-]{20,}"
        ),
    ),
)

_FAKE_PLACEHOLDER_HINTS = ("example", "placeholder", "your_key", "dummy", "xxxxxx", "00000000")

_DB_URI_PASSWORD_RE = re.compile(
    r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://"
    r"([^:\s/@\"'`]+):([^@\s/\"'`]+)@([^\s/\"'`]+)",
    re.IGNORECASE,
)

_DB_PLACEHOLDER_PASS_RE = re.compile(
    r"^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]+>|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"password|changeme|example|your_[a-z0-9_]+|dummy|xxxx+|placeholder|\*+)$",
    re.IGNORECASE,
)


def _redact(token: str) -> str:
    if len(token) <= 10:
        return "****"
    return f"{token[:6]}...{token[-3:]}"


def scan_secrets(content: str, file_path: str) -> list[Finding]:
    """Scan text content for leaked API keys, tokens, and private keys."""
    findings: list[Finding] = []
    lines = content.splitlines()

    for line_no, line in enumerate(lines, start=1):
        seen_spans: set[tuple[int, int]] = set()
        for rule_id, label, pattern in _SECRET_SPECS:
            for match in pattern.finditer(line):
                span = (match.start(), match.end())
                if any(s <= span[0] and span[1] <= e for s, e in seen_spans):
                    continue
                token = match.group(0)
                lowered = token.lower()
                if any(hint in lowered for hint in _FAKE_PLACEHOLDER_HINTS):
                    continue
                seen_spans.add(span)
                meta = _META_BY_ID[rule_id]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=f"Detected hardcoded {label} ({_redact(token)}).",
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=match.start() + 1,
                        snippet=line.replace(token, _redact(token)).strip()[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )

        # AG306: Database/broker URI with embedded literal password
        for uri_match in _DB_URI_PASSWORD_RE.finditer(line):
            scheme, user, password, host = uri_match.groups()
            if _DB_PLACEHOLDER_PASS_RE.match(password):
                continue
            meta = _META_BY_ID["AG306"]
            redacted_uri = f"{scheme}://{user}:****@{host}"
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=(
                        f"Detected {scheme} connection URI with embedded password "
                        f"({redacted_uri})."
                    ),
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=uri_match.start() + 1,
                    snippet=line.replace(uri_match.group(0), redacted_uri).strip()[:140],
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

    return findings

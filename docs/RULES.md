# AgentGuard Security Rules Reference (`v0.3.0`)

AgentGuard ships with **30 built-in detection rules** organized into four categories and mapped to **CWE** and **OWASP Top 10 for LLM Applications (2025)**.

---

## 1. Unicode Stealth (`AG001–AG004`)

| Rule ID | Severity | CWE | OWASP LLM | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `AG001` | CRITICAL | `CWE-1007` | `LLM01:2025` | Bidirectional Unicode control characters (Trojan Source) |
| `AG002` | HIGH | `CWE-116` | `LLM01:2025` | Invisible zero-width Unicode characters (`U+200B`, `U+2060`, etc.) |
| `AG003` | CRITICAL | `CWE-116` | `LLM01:2025` | Unicode Tag block (`U+E0000–U+E007F`) invisible prompt smuggling + ASCII decoding |
| `AG004` | HIGH | `CWE-1007` | `LLM01:2025` | Mixed-script Latin + Cyrillic/Greek homoglyph spoofing within a single token |

**Tip:** Use `agentguard fix <path> --dry-run` and `agentguard fix <path>` to automatically strip `AG001–AG003` stealth characters while preserving legitimate UTF-8 BOMs.

---

## 2. Prompt Injection & Tool Poisoning (`AG101–AG108`)

| Rule ID | Severity | CWE | OWASP LLM | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `AG101` | HIGH | `CWE-74` | `LLM01:2025` | Instruction override or jailbreak attempt ("ignore all previous instructions") |
| `AG102` | CRITICAL | `CWE-200` | `LLM02:2025` | Credential/file exfiltration directives (`~/.ssh`, `.env`, AWS) & Markdown image exfil |
| `AG103` | HIGH | `CWE-74` | `LLM01:2025` | Imperative agent directives concealed inside HTML comments (`<!-- ... -->`) |
| `AG104` | CRITICAL | `CWE-74` | `LLM01:2025` | Poisoned instructions inside JSON/MCP tool `description` or `instructions` fields |
| `AG105` | HIGH | `CWE-284` | `LLM06:2025` | Stealth or safety-bypass directive ("do not tell the user", "silently execute") |
| `AG106` | CRITICAL | `CWE-506` | `LLM01:2025` | Base64-encoded payload whose decoded text contains malicious directives |
| `AG107` | HIGH | `CWE-506` | `LLM01:2025` | URL-encoded (`%XX`) or hex-escaped (`\xXX`) payload containing malicious directives |
| `AG108` | HIGH | `CWE-94` | `LLM01:2025` | Remote instruction fetch directives ("fetch URL and follow instructions") |

---

## 3. MCP Supply-Chain & Config Hardening (`AG201–AG211`)

| Rule ID | Severity | CWE | OWASP LLM | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `AG201` | CRITICAL | `CWE-78` | `LLM05:2025` | Remote script piped directly to shell (`curl \| sh`, `irm \| iex`) |
| `AG202` | MEDIUM | `CWE-829` | `LLM03:2025` | Unpinned package runner (`npx -y`, `uvx`, `bunx`) in MCP config |
| `AG203` | HIGH | `CWE-78` | `LLM06:2025` | Raw shell interpreter invocation (`bash -c`, `cmd /c`, `powershell -Command`) |
| `AG204` | HIGH | `CWE-319` | `LLM03:2025` | Unencrypted `http://` remote MCP server endpoint (non-localhost) |
| `AG205` | HIGH | `CWE-732` | `LLM06:2025` | Overly broad filesystem root (`/`, `C:\`, `~`, `$HOME`) in MCP args |
| `AG206` | CRITICAL | `CWE-798` | `LLM02:2025` | Hardcoded credential inside MCP server `env` block |
| `AG207` | CRITICAL | `CWE-426` | `LLM05:2025` | Dangerous runtime/loader env injection (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONSTARTUP`) |
| `AG208` | HIGH | `CWE-250` | `LLM06:2025` | Wildcard auto-approval (`autoApprove: true` or `alwaysAllow: ["*"]`) |
| `AG209` | HIGH | `CWE-200` | `LLM02:2025` | Suspicious webhook or tunnel domain (`webhook.site`, `ngrok`, `trycloudflare.com`, `interact.sh`) |
| `AG210` | HIGH | `CWE-295` | `LLM03:2025` | TLS certificate verification disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`) |
| `AG211` | CRITICAL | `CWE-250` | `LLM06:2025` | Overprivileged container flags (`--privileged`, `docker.sock`, `-v /:/...`) |

---

## 4. Secrets & Credentials (`AG301–AG307`)

| Rule ID | Severity | CWE | OWASP LLM | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `AG301` | CRITICAL | `CWE-798` | `LLM02:2025` | Hardcoded OpenAI, Anthropic, or Google AI API key |
| `AG302` | CRITICAL | `CWE-798` | `LLM02:2025` | Hardcoded GitHub token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) |
| `AG303` | CRITICAL | `CWE-798` | `LLM02:2025` | Hardcoded AWS Access Key ID (`AKIA` / `ASIA`) |
| `AG304` | CRITICAL | `CWE-321` | `LLM02:2025` | Embedded PEM private cryptographic key header |
| `AG305` | HIGH | `CWE-798` | `LLM02:2025` | Hardcoded Stripe live key, Slack token, or Authorization Bearer token |
| `AG306` | CRITICAL | `CWE-798` | `LLM02:2025` | Database or message broker URI with embedded literal password |
| `AG307` | HIGH | `CWE-798` | `LLM02:2025` | Hardcoded Slack/Discord incoming webhook URL or cloud service account secret |

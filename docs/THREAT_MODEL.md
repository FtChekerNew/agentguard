# AgentGuard Threat Model

Because **AgentGuard** is a static security analyzer specifically designed to inspect **untrusted third-party repositories, AI agent skills, and MCP server manifests**, its own parser and reporting pipeline sit directly on an adversarial trust boundary.

This document outlines AgentGuard's attack surface, trust boundaries, and built-in defensive controls.

---

## 1. Trust Boundaries

| Input / Boundary | Trust Level | Threats |
| :--- | :--- | :--- |
| Scanned repository files (`mcp.json`, `SKILL.md`, `AGENTS.md`, etc.) | **Untrusted** | Symlink traversal, oversized files, binary payloads, malformed UTF-8, deeply nested JSON, ReDoS strings |
| Custom rule packs (`--rules-file`) | **Semi-trusted** (user/org controlled) | Malformed JSON, invalid regular expressions, missing schema fields |
| Project config (`.agentguard.json`) & baseline files | **Semi-trusted** (repo controlled) | Invalid types, malformed JSON, path issues |
| Output reports (Terminal, HTML, Markdown, SARIF) | **Consumed by developers / CI / browsers** | Terminal ANSI injection, HTML XSS via crafted filenames or snippets, secret re-leakage in logs |

---

## 2. Mitigations Implemented in AgentGuard

### 2.1 Filesystem & Symlink Traversal (`discovery.py`)
- **Risk:** A malicious repository could include a symlink inside `.cursor/rules/` or `skills/` pointing outside the workspace (e.g., `/etc/passwd` or `~/.ssh/id_rsa`), causing a CI runner or local scan to read sensitive host files or fail.
- **Control:** `discover_files()` checks `file_path.is_symlink()`, resolves the target with `resolve(strict=True)`, and **skips any symlink** that is broken or resolves outside the scanned root directory (`is_relative_to(root)`).

### 2.2 Resource Exhaustion & Parser DoS (`scanner.py`, `prompt_injection.py`)
- **File size limit:** Files exceeding `max_file_size_bytes` (default **1 MiB**) and files containing null bytes in the first 4096 bytes (binaries) are skipped before decoding.
- **JSON recursion cap:** `_walk_json_descriptions()` enforces `_MAX_JSON_DEPTH = 32` to prevent `RecursionError` on deeply nested adversarial JSON manifests.
- **Line scan cap:** Per-line regex evaluation in `prompt_injection.py` is bounded to `_MAX_LINE_SCAN_CHARS = 16_384` characters to mitigate catastrophic backtracking on single-line minified blobs.

### 2.3 Report & Log Safety (`reporters.py`, `secrets.py`, `mcp_config.py`, `unicode_stealth.py`)
- **HTML XSS prevention:** `format_html()` passes **every** dynamic field (`target`, `file_path`, `rule_id`, `title`, `message`, `snippet`, `remediation`) through `html.escape()` before rendering HTML.
- **Markdown table escaping:** `format_markdown()` escapes `|` and newlines in finding messages.
- **Invisible character escaping:** `unicode_stealth.py` escapes Bidi, zero-width, and Unicode Tag characters into visible `\uXXXX` / `\UXXXXXXXX` sequences in snippets so terminal viewers and code reviews are not visually spoofed.
- **Credential redaction:** `AG206`, `AG301–AG306` redact matched API keys, tokens, and database URI passwords in both `message` and `snippet` so CI logs and SARIF uploads never re-expose full secrets.

### 2.4 Zero-Dependency Execution & Static Analysis Hygiene
- **No dynamic code evaluation:** AgentGuard never calls `eval`, `exec`, `pickle`, `yaml.load`, or subprocesses on scanned inputs, and has **zero third-party runtime dependencies**.
- **Continuous self-verification:** Every commit runs Python **CodeQL** (`codeql.yml`), **Ruff** + **pytest** across Python 3.10–3.13 (`ci.yml`), **AgentGuard Self-Scan** with SARIF upload (`agentguard-self-scan.yml`), and **Dependabot** (`dependabot.yml`).

---

## 3. Out-of-Scope / Residual Risks

- **Static-only analysis:** AgentGuard does not execute MCP servers or inspect runtime network traffic; dynamic behavior of remote MCP tools after startup requires runtime sandboxing.
- **Custom regex packs:** User-supplied regex patterns in `--rules-file` are compiled directly with Python's `re` engine; authors of custom rules should avoid nested-quantifier regexes.
- **Semantic obfuscation:** Multi-step natural language social engineering without known directive structures, tool names, or encodings may require LLM-assisted review (e.g., Codex Security) alongside static rules.

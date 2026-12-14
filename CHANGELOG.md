# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0] - 2026-12-14

### Added
- **4 new security rules (30 built-in rules total):**
  - `AG108`: Remote instruction fetch directives ("fetch URL and follow instructions").
  - `AG210`: TLS certificate verification disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY`, `curl -k`).
  - `AG211`: Overprivileged Docker/Podman container flags in MCP configs (`--privileged`, `--net=host`, `/var/run/docker.sock`, root host bind mounts).
  - `AG307`: Hardcoded Slack and Discord incoming webhook URLs (with automatic redaction).
- **MCP package auto-pinning (`agentguard fix --pin-mcp`):** Resolves latest npm and PyPI versions for unpinned `npx`/`uvx`/`bunx` MCP servers.
- **Git diff & staged-only scanning (`--staged`, `--diff BASE`):** Audit only changed files in pre-commit and PR pipelines.
- **Expanded GitHub Action (`action.yml`):** Added `baseline`, `rules-file`, and `html-file` inputs.

## [0.2.1] - 2026-12-14

### Changed
- Renamed the GitHub Action in `action.yml` to `AgentGuard MCP & AI Audit` for unique GitHub Marketplace publishing.

## [0.2.0] - 2026-12-14

### Added
- **6 new security rules (26 total):**
  - `AG004`: Mixed-script Latin + Cyrillic/Greek homoglyph spoofing detection.
  - `AG107`: URL-encoded (`%XX`) and hex-escaped (`\xXX`) malicious payload decoding.
  - `AG207`: Dangerous runtime loader env injection (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONSTARTUP`, etc.).
  - `AG208`: Wildcard tool auto-approval (`autoApprove`, `alwaysAllow`, `trustedTools`).
  - `AG209`: Suspicious webhook/tunnel exfiltration domains (`webhook.site`, `ngrok`, `trycloudflare.com`, `interact.sh`).
  - `AG306`: Database and broker connection URIs with embedded literal passwords.
- **Baseline mode (`--write-baseline`, `--baseline`)** with line-independent SHA-256 fingerprints.
- **Project configuration (`.agentguard.json` / `--config`)** with CLI override precedence.
- **Self-contained dark-mode HTML audit reporter (`--format html`)** with strict XSS escaping.
- **Parser & filesystem hardening:** symlink-escape protection in `discover_files`, JSON recursion depth cap (`32`), and line-length scan cap (`16 KiB`).
- **Security workflows & docs:** Python CodeQL analysis (`codeql.yml`), AgentGuard SARIF self-scan (`agentguard-self-scan.yml`), Dependabot (`dependabot.yml`), `docs/THREAT_MODEL.md`, `docs/RULES.md`, and `docs/CI_INTEGRATION.md`.

## [0.1.0] - 2026-12-14

### Added
- Initial release of `agentguard-audit` with zero runtime dependencies.
- Automatic discovery for MCP configs (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`), AI skills (`SKILL.md`), and agent rule files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`).
- 20 built-in security rules across Unicode stealth (`AG001–AG003`), prompt injection, tool poisoning & Base64 payload decoding (`AG101–AG106`), MCP config hardening (`AG201–AG206`), and secret detection (`AG301–AG305`).
- Stealth Unicode auto-sanitizer (`agentguard fix`, including `--dry-run`).
- Custom JSON rule pack support via `--rules-file` (see `examples/custom_rules.json`).
- Terminal, JSON, Markdown, and SARIF 2.1.0 output reporters.
- Inline suppression comments (`agentguard: ignore[AG...]`) and `.agentguardignore` support.
- Composite GitHub Action (`action.yml`) with PR job summary and SARIF upload support.

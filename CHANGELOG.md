# Changelog

All notable changes to this project will be documented in this file.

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

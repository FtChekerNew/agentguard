# CI/CD & Project Configuration Guide

## 1. Project Configuration (`.agentguard.json`)

Place an `.agentguard.json` file at the root of your repository so every local run and CI job shares the same policy:

```json
{
  "fail_on": "high",
  "min_severity": "low",
  "ignore_rules": ["AG202"],
  "exclude_patterns": ["examples/vulnerable_*", "tests/**"],
  "scan_all_files": false,
  "custom_rules_file": "examples/custom_rules.json",
  "baseline_file": ".agentguard-baseline.json"
}
```

Explicit CLI flags (`--fail-on`, `--ignore-rule`, `--rules-file`, `--baseline`) always override or extend `.agentguard.json`.

---

## 2. Baseline Mode (Adopt Without Breaking Existing Repos)

Record existing findings once, commit `.agentguard-baseline.json`, and fail CI only on **newly introduced** issues:

```bash
# 1. Capture existing findings into a baseline file
agentguard scan . --write-baseline .agentguard-baseline.json

# 2. Enforce only new findings in CI
agentguard scan . --baseline .agentguard-baseline.json
```

Baselines use line-independent SHA-256 fingerprints (`rule_id + file_path + normalized_snippet`), so shifting line numbers elsewhere in a file won't cause false regressions.

---

## 3. GitHub Actions + SARIF Code Scanning

```yaml
name: AgentGuard Security Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run AgentGuard
        uses: FtChekerNew/agentguard@v0.2.0
        with:
          path: "."
          fail-on: "high"
          sarif-file: "agentguard.sarif"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: agentguard.sarif
```

---

## 4. Diff-Only & Staged Scanning (`--staged` / `--diff`)

Speed up pre-commit and PR checks by auditing only modified files:

```bash
# Audit only staged files before committing
agentguard scan . --staged

# Audit only files changed in a PR relative to main
agentguard scan . --diff origin/main
```

---

## 5. HTML Audit Reports

Export a self-contained dark-mode HTML security report for audit artifacts:

```bash
agentguard scan . --format html --output agentguard-report.html
```

---

## 5. Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/FtChekerNew/agentguard
    rev: v0.2.0
    hooks:
      - id: agentguard
```

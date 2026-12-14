# Contributing to AgentGuard

Thank you for helping make AI agent and MCP ecosystems safer!

## Development Setup

```bash
git clone https://github.com/FtChekerNew/agentguard.git
cd agentguard
python -m venv .venv
source .venv/bin/activate  # On Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running Tests and Linters

```bash
python -m unittest discover -s tests -v
# or
pytest -v

# Lint
ruff check src tests
```

## Adding a New Detection Rule

1. Choose the appropriate module under `src/agentguard/rules/` (or create a new module and register it in `src/agentguard/rules/__init__.py`).
2. Assign the next available `AGxxx` rule ID with a clear `RuleMeta` including `severity`, `category`, `cwe`, `owasp_llm`, and `remediation`.
3. Ensure zero third-party runtime dependencies—stick to Python 3.10+ standard library.
4. Keep regexes linear-time (avoid catastrophic backtracking / ReDoS).
5. Add unit tests covering both **true positives** and **benign inputs** (zero false positives).
6. Update the rules table in `README.md`.

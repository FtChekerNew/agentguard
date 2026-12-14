"""Baseline fingerprint generation and filtering for AgentGuard."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from agentguard.models import Finding, ScanResult


def finding_fingerprint(finding: Finding) -> str:
    """Return a stable line-independent fingerprint for a security finding."""
    normalized_snippet = " ".join(finding.snippet.strip().split())
    payload = f"{finding.rule_id}|{finding.file_path}|{normalized_snippet}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def save_baseline(result: ScanResult, path: str | Path) -> None:
    """Write a JSON baseline file containing fingerprints of current findings."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fingerprints = sorted({finding_fingerprint(f) for f in result.findings})
    payload = {
        "version": 1,
        "fingerprints": fingerprints,
    }
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline fingerprints from a JSON baseline file."""
    baseline_path = Path(path)
    if not baseline_path.is_file():
        raise ValueError(f"Baseline file does not exist: {baseline_path}")
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse baseline file {baseline_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise ValueError("Baseline JSON must be an object containing a 'fingerprints' list.")
    return {str(item).strip() for item in data["fingerprints"] if str(item).strip()}


def filter_baselined(
    findings: list[Finding],
    baseline: set[str],
) -> tuple[list[Finding], int]:
    """Filter out findings already present in `baseline`, returning (remaining, suppressed)."""
    if not baseline:
        return findings, 0
    remaining: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if finding_fingerprint(finding) in baseline:
            suppressed += 1
        else:
            remaining.append(finding)
    return remaining, suppressed

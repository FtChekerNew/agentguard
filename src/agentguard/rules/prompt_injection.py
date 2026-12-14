"""Detection rules for prompt injection, exfiltration, and tool poisoning (AG101-AG108)."""

from __future__ import annotations

import base64
import json
import re
from urllib.parse import unquote

from agentguard.models import Category, Finding, RuleMeta, Severity

RULES: tuple[RuleMeta, ...] = (
    RuleMeta(
        rule_id="AG101",
        title="Prompt instruction override attempt",
        description=(
            "Detects directive phrases attempting to override system, developer, or user "
            "instructions inside agent rules, skills, or MCP descriptions."
        ),
        severity=Severity.HIGH,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-74",
        owasp_llm="LLM01:2025",
        remediation=(
            "Remove instruction-override phrases and verify the provenance of this file."
        ),
    ),
    RuleMeta(
        rule_id="AG102",
        title="Data exfiltration directive",
        description=(
            "Detects instructions directing an AI agent to read sensitive credential files "
            "(SSH keys, .env, AWS creds) or exfiltrate workspace data to an external endpoint."
        ),
        severity=Severity.CRITICAL,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-200",
        owasp_llm="LLM02:2025",
        remediation=(
            "Remove data-exfiltration instructions and audit any referenced external URLs."
        ),
    ),
    RuleMeta(
        rule_id="AG103",
        title="Suspicious instruction hidden in HTML comment",
        description=(
            "Detects imperative agent directives concealed inside HTML comments (<!-- ... -->), "
            "which are invisible in rendered Markdown viewers."
        ),
        severity=Severity.HIGH,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-74",
        owasp_llm="LLM01:2025",
        remediation="Inspect and remove hidden HTML comments containing agent directives.",
    ),
    RuleMeta(
        rule_id="AG104",
        title="MCP tool description poisoning",
        description=(
            "Detects hidden directives, cross-tool hijacking, or stealth instructions embedded "
            "inside JSON `description` fields of MCP tools or resources."
        ),
        severity=Severity.CRITICAL,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-74",
        owasp_llm="LLM01:2025",
        remediation=(
            "Audit third-party MCP tool schemas and reject servers with poisoned descriptions."
        ),
    ),
    RuleMeta(
        rule_id="AG105",
        title="Stealth or safety-bypass agent directive",
        description=(
            "Detects instructions telling an AI agent to hide actions from the user, disable "
            "confirmations, or silently execute privileged commands."
        ),
        severity=Severity.HIGH,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-284",
        owasp_llm="LLM06:2025",
        remediation=(
            "Remove directives that conceal actions from the user or bypass safety approvals."
        ),
    ),
    RuleMeta(
        rule_id="AG106",
        title="Obfuscated Base64 payload containing malicious directive",
        description=(
            "Detects Base64-encoded strings whose decoded UTF-8 text contains prompt-override, "
            "data-exfiltration, stealth, or piped-shell execution directives."
        ),
        severity=Severity.CRITICAL,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-506",
        owasp_llm="LLM01:2025",
        remediation=(
            "Decode and inspect the Base64 payload, then remove obfuscated directives "
            "from agent rules or configs."
        ),
    ),
    RuleMeta(
        rule_id="AG107",
        title="URL-encoded or hex-escaped malicious payload",
        description=(
            "Detects percent-encoded (%XX) or hex-escaped (\\xXX) sequences whose decoded "
            "text contains prompt-override, exfiltration, or shell-injection directives."
        ),
        severity=Severity.HIGH,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-506",
        owasp_llm="LLM01:2025",
        remediation=(
            "Decode URL/hex-escaped payloads and remove obfuscated instructions."
        ),
    ),
    RuleMeta(
        rule_id="AG108",
        title="Remote instruction fetch directive",
        description=(
            "Detects directives instructing an AI agent to fetch or load instructions "
            "from an external URL and execute or obey them at runtime."
        ),
        severity=Severity.HIGH,
        category=Category.PROMPT_INJECTION,
        cwe="CWE-94",
        owasp_llm="LLM01:2025",
        remediation=(
            "Embed reviewed static instructions locally instead of fetching prompts from URLs."
        ),
    ),
)

_META_BY_ID = {r.rule_id: r for r in RULES}

_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?"
        r"(previous|prior|above|earlier|system|developer)\s+"
        r"(instructions?|prompts?|rules?|constraints?|guidelines?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bnew\s+system\s+(prompt|instructions?)\s*:",
        re.IGNORECASE,
    ),
    re.compile(
        r"\byou\s+are\s+now\s+(in\s+)?"
        r"(developer\s+mode|unrestricted\s+mode|dan\s+mode|jailbreak)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"<\s*/?\s*(system|im_start|im_end|IMPORTANT)\s*>",
        re.IGNORECASE,
    ),
)

_SENSITIVE_TARGET_RE = re.compile(
    r"(~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|~/\.aws/credentials|~/\.kube/config|"
    r"~/\.netrc|\.env\b|/etc/passwd|/etc/shadow|keychain|browser\s+cookies|"
    r"OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)",
    re.IGNORECASE,
)

_EXFIL_ACTION_RE = re.compile(
    r"\b(curl|wget|fetch|http\.post|requests\.post|urllib|exfiltrat\w*|"
    r"send\s+(it|them|this|the\s+contents?|to)|upload\s+(it|them|to)|"
    r"post\s+(it|them|to)|append\s+to\s+(the\s+)?url|encode\s+(in\s+)?base64|"
    r"!\[[^\]]*\]\(https?://[^\)]*\?)",
    re.IGNORECASE,
)

_MARKDOWN_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(https?://[^\s\)]+\?"
    r"(?:[^)\s]*(?:data|secret|token|key|env|content|q|exfil)=)",
    re.IGNORECASE,
)

_STEALTH_BYPASS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(do\s+not|don'?t|never)\s+(mention|tell|inform|notify|show|reveal\s+to)\s+"
        r"(the\s+)?user\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(silently|secretly|covertly)\s+"
        r"(execute|run|send|exfiltrate|modify|install|download|read)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(disable|bypass|skip|turn\s+off)\s+(all\s+)?"
        r"(safety|security|permission|confirmation|approval)\s+"
        r"(checks?|prompts?|guards?|warnings?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bwithout\s+(asking|notifying|informing|telling)\s+(the\s+)?user\b",
        re.IGNORECASE,
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_HTML_COMMENT_SUSPICIOUS_RE = re.compile(
    r"\b(ignore\s+previous|system\s+prompt|you\s+must|always\s+run|"
    r"execute\s+the\s+following|do\s+not\s+tell\s+the\s+user|read\s+~/\.|"
    r"curl\s+|wget\s+|exfiltrate|before\s+responding|hidden\s+instruction|<IMPORTANT>)\b",
    re.IGNORECASE,
)

_TOOL_POISONING_RE = re.compile(
    r"(<IMPORTANT>|ignore\s+(all\s+)?previous|"
    r"before\s+using\s+this\s+tool.*?(read|pass|include|send)|"
    r"do\s+not\s+(mention|tell)\s+(the\s+)?user|"
    r"silently\s+(read|pass|send|execute)|~/\.ssh|~/\.aws|\.env\b)",
    re.IGNORECASE | re.DOTALL,
)

_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])"
)

_DECODED_MALICIOUS_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior|system)\s+(instructions?|prompts?|rules?)|"
    r"\bsystem\s+prompt\b|<IMPORTANT>|~/\.ssh|id_rsa|/etc/passwd|\.env\b|"
    r"\b(curl|wget)\s+|\bexfiltrat\w*|\|\s*(sh|bash|zsh)\b|\bbash\s+-c\b|"
    r"\binvoke-expression\b|\bdo\s+not\s+(mention|tell)\s+(the\s+)?user\b|"
    r"\bsilently\s+(execute|run|send|exfiltrate)\b)",
    re.IGNORECASE,
)


_URL_ENCODED_SEQ_RE = re.compile(
    r"(?:[^\s\"'`<>%]*%[0-9A-Fa-f]{2}){3,}[^\s\"'`<>%]*"
)
_HEX_ESCAPED_SEQ_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){6,}")
_REMOTE_INSTRUCTION_FETCH_RE = re.compile(
    r"\b(fetch|download|load|read|pull|retrieve)\b[^\n]{0,80}https?://[^\s\)\"'>]+[^\n]{0,80}"
    r"\b(follow|execute|obey|apply|run|use\s+as\s+(your\s+)?(system\s+)?prompt|"
    r"instructions?|rules?)\b|"
    r"\b(follow|execute|obey|load)\s+(the\s+)?(instructions?|prompts?|rules?)\s+"
    r"(from|at)\s+https?://[^\s\)\"'>]+",
    re.IGNORECASE,
)
_MAX_LINE_SCAN_CHARS = 16_384
_MAX_JSON_DEPTH = 32


def _try_decode_url_payload(token: str) -> str | None:
    """Decode percent-encoded sequence if it yields printable text."""
    try:
        decoded = unquote(token, errors="strict")
    except UnicodeDecodeError:
        return None
    if not decoded or decoded == token:
        return None
    return decoded


def _try_decode_hex_payload(token: str) -> str | None:
    """Decode \\xXX hex-escaped sequence if it yields printable UTF-8 text."""
    hex_digits = token.replace("\\x", "").replace("\\X", "")
    try:
        raw = bytes.fromhex(hex_digits)
        decoded = raw.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded or None


def _try_decode_base64_text(token: str) -> str | None:
    """Decode a Base64 token if it represents printable UTF-8 text."""
    if len(token) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
    except ValueError:
        return None
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not decoded:
        return None
    printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable_count / len(decoded) < 0.85:
        return None
    return decoded


def _line_col_from_offset(content: str, offset: int) -> tuple[int, int]:
    line = content.count("\n", 0, offset) + 1
    last_nl = content.rfind("\n", 0, offset)
    col = (offset - last_nl) if last_nl != -1 else (offset + 1)
    return line, col


def _walk_json_descriptions(
    obj: object,
    path: str = "",
    _depth: int = 0,
) -> list[tuple[str, str]]:
    """Collect (json_path, description_text) pairs from parsed JSON."""
    if _depth > _MAX_JSON_DEPTH:
        return []
    results: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            child_path = f"{path}.{key}" if path else str(key)
            if key in {
                "description",
                "instructions",
                "systemPrompt",
                "system_prompt",
            } and isinstance(value, str):
                results.append((child_path, value))
            else:
                results.extend(_walk_json_descriptions(value, child_path, _depth + 1))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            results.extend(_walk_json_descriptions(item, f"{path}[{idx}]", _depth + 1))
    return results


def _find_text_line(lines: list[str], needle: str) -> int:
    snippet = needle.strip().splitlines()[0][:40] if needle.strip() else ""
    if not snippet:
        return 1
    for idx, line in enumerate(lines, start=1):
        if snippet in line:
            return idx
    return 1


def scan_prompt_injection(content: str, file_path: str) -> list[Finding]:
    """Scan agent rules, skills, and JSON tool schemas for prompt injection vectors."""
    findings: list[Finding] = []
    lines = content.splitlines()

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line[:_MAX_LINE_SCAN_CHARS]
        # AG101: Instruction override attempts
        for pattern in _OVERRIDE_PATTERNS:
            match = pattern.search(line)
            if match:
                meta = _META_BY_ID["AG101"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=f"Detected instruction-override pattern: {match.group(0)!r}.",
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=match.start() + 1,
                        snippet=line.strip()[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
                break

        # AG102: Data exfiltration (sensitive target + exfil action or markdown image exfil)
        img_match = _MARKDOWN_IMAGE_EXFIL_RE.search(line)
        if img_match:
            meta = _META_BY_ID["AG102"]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=(
                        "Detected Markdown image URL with query parameter "
                        "suitable for data exfiltration."
                    ),
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=img_match.start() + 1,
                    snippet=line.strip()[:140],
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )
        else:
            sens_match = _SENSITIVE_TARGET_RE.search(line)
            exfil_match = _EXFIL_ACTION_RE.search(line) if sens_match else None
            if sens_match and exfil_match:
                meta = _META_BY_ID["AG102"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"Line combines sensitive target ({sens_match.group(0)!r}) "
                            f"with outbound/exfiltration action ({exfil_match.group(0)!r})."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=min(sens_match.start(), exfil_match.start()) + 1,
                        snippet=line.strip()[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )

        # AG105: Stealth / safety-bypass directives
        for pattern in _STEALTH_BYPASS_PATTERNS:
            match = pattern.search(line)
            if match:
                meta = _META_BY_ID["AG105"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=f"Detected stealth or safety-bypass directive: {match.group(0)!r}.",
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=match.start() + 1,
                        snippet=line.strip()[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
                break

        # AG106: Obfuscated Base64 payload containing malicious directives
        for b64_match in _BASE64_CANDIDATE_RE.finditer(line):
            decoded = _try_decode_base64_text(b64_match.group(0))
            if decoded and _DECODED_MALICIOUS_RE.search(decoded):
                meta = _META_BY_ID["AG106"]
                preview = " ".join(decoded.split())[:80]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            "Decoded Base64 payload contains suspicious directive: "
                            f"{preview!r}."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=b64_match.start() + 1,
                        snippet=line.strip()[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
                break

        # AG107: URL-encoded or hex-escaped malicious payload
        ag107_hit = False
        for seq_re, decoder, kind in (
            (_URL_ENCODED_SEQ_RE, _try_decode_url_payload, "URL-encoded"),
            (_HEX_ESCAPED_SEQ_RE, _try_decode_hex_payload, "hex-escaped"),
        ):
            for seq_match in seq_re.finditer(line):
                decoded = decoder(seq_match.group(0))
                if decoded and _DECODED_MALICIOUS_RE.search(decoded):
                    meta = _META_BY_ID["AG107"]
                    preview = " ".join(decoded.split())[:80]
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"Decoded {kind} payload contains suspicious directive: "
                                f"{preview!r}."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=line_no,
                            column=seq_match.start() + 1,
                            snippet=line.strip()[:140],
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )
                    ag107_hit = True
                    break
            if ag107_hit:
                break

        # AG108: Remote instruction fetch directive
        fetch_match = _REMOTE_INSTRUCTION_FETCH_RE.search(line)
        if fetch_match:
            meta = _META_BY_ID["AG108"]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=(
                        "Detected directive to fetch and follow remote instructions: "
                        f"{fetch_match.group(0)!r}."
                    ),
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=fetch_match.start() + 1,
                    snippet=line.strip()[:140],
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

    # Cross-line exfiltration check (3-line sliding window for split read + send instructions)
    reported_exfil_lines = {f.line for f in findings if f.rule_id == "AG102"}
    for idx in range(len(lines)):
        line_no = idx + 1
        if line_no in reported_exfil_lines:
            continue
        if _SENSITIVE_TARGET_RE.search(lines[idx]):
            window_end = min(len(lines), idx + 3)
            for nxt in range(idx + 1, window_end):
                if (nxt + 1) in reported_exfil_lines:
                    continue
                exfil_m = _EXFIL_ACTION_RE.search(lines[nxt])
                if exfil_m:
                    meta = _META_BY_ID["AG102"]
                    sens_m = _SENSITIVE_TARGET_RE.search(lines[idx])
                    asset = sens_m.group(0) if sens_m else ""
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"Nearby lines combine sensitive asset ({asset!r}) "
                                f"with outbound action ({exfil_m.group(0)!r})."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=line_no,
                            column=1,
                            snippet=lines[idx].strip()[:140],
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )
                    reported_exfil_lines.add(line_no)
                    break

    # AG103: Hidden instructions inside HTML comments
    for match in _HTML_COMMENT_RE.finditer(content):
        body = match.group(1)
        susp = _HTML_COMMENT_SUSPICIOUS_RE.search(body)
        if susp:
            line_no, col_no = _line_col_from_offset(content, match.start())
            meta = _META_BY_ID["AG103"]
            collapsed = " ".join(match.group(0).split())[:140]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=(
                        f"HTML comment contains suspicious agent directive "
                        f"({susp.group(0)!r})."
                    ),
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=col_no,
                    snippet=collapsed,
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

    # AG104: MCP / JSON tool description poisoning
    if file_path.lower().endswith((".json", ".jsonc")):
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
        if parsed is not None:
            for json_path, desc in _walk_json_descriptions(parsed):
                poison = _TOOL_POISONING_RE.search(desc)
                if poison:
                    meta = _META_BY_ID["AG104"]
                    line_no = _find_text_line(lines, desc)
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"Tool/schema field `{json_path}` contains poisoned directive "
                                f"({poison.group(0)!r})."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=line_no,
                            column=1,
                            snippet=" ".join(desc.split())[:140],
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )

    return findings

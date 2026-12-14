"""Detection rules for hidden/invisible Unicode stealth attacks (AG001-AG004)."""

from __future__ import annotations

import re

from agentguard.models import Category, Finding, RuleMeta, Severity

# Bidirectional control characters (Trojan Source / CVE-2021-42574).
BIDI_CONTROL_CHARS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

# Zero-width & invisible formatting characters often used to hide text or split tokens.
ZERO_WIDTH_CHARS: frozenset[int] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x2060,  # WORD JOINER
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM when not at start of file)
    }
)

# Unicode Tags block (U+E0000 - U+E007F) — used for invisible ASCII prompt smuggling.
TAG_BLOCK_START = 0xE0000
TAG_BLOCK_END = 0xE007F

RULES: tuple[RuleMeta, ...] = (
    RuleMeta(
        rule_id="AG001",
        title="Bidirectional Unicode control character",
        description=(
            "Detects Unicode bidirectional (Bidi) override and isolate characters that can "
            "visually reorder text in editors and code reviews (Trojan Source)."
        ),
        severity=Severity.CRITICAL,
        category=Category.UNICODE_STEALTH,
        cwe="CWE-1007",
        owasp_llm="LLM01:2025",
        remediation=(
            "Remove all Unicode Bidi control characters and inspect surrounding instructions."
        ),
    ),
    RuleMeta(
        rule_id="AG002",
        title="Invisible zero-width Unicode character",
        description=(
            "Detects invisible zero-width formatting characters that can conceal malicious "
            "prompt payloads or bypass naive string filters."
        ),
        severity=Severity.HIGH,
        category=Category.UNICODE_STEALTH,
        cwe="CWE-116",
        owasp_llm="LLM01:2025",
        remediation="Strip invisible zero-width characters from prompt, rule, and config files.",
    ),
    RuleMeta(
        rule_id="AG003",
        title="Unicode Tag character prompt smuggling",
        description=(
            "Detects characters in the Unicode Tags block (U+E0000-U+E007F), widely abused "
            "to embed completely invisible ASCII prompt-injection instructions."
        ),
        severity=Severity.CRITICAL,
        category=Category.UNICODE_STEALTH,
        cwe="CWE-116",
        owasp_llm="LLM01:2025",
        remediation=(
            "Decode and inspect the hidden payload, then remove all Unicode Tag characters."
        ),
    ),
    RuleMeta(
        rule_id="AG004",
        title="Mixed-script Unicode homoglyph spoofing",
        description=(
            "Detects single tokens or hostnames mixing Latin letters with Cyrillic or Greek "
            "homoglyphs to spoof domains, identifiers, or bypass keyword filters."
        ),
        severity=Severity.HIGH,
        category=Category.UNICODE_STEALTH,
        cwe="CWE-1007",
        owasp_llm="LLM01:2025",
        remediation=(
            "Replace mixed-script lookalike characters with pure ASCII or pure target-script text."
        ),
    ),
)

_META_BY_ID = {r.rule_id: r for r in RULES}

_MIXED_SCRIPT_TOKEN_RE = re.compile(r"[A-Za-z0-9\u0370-\u03FF\u0400-\u04FF._-]+")
_HAS_LATIN_RE = re.compile(r"[A-Za-z]")
_HAS_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_HAS_GREEK_RE = re.compile(r"[\u0370-\u03FF]")


def _decode_tag_payload(line: str) -> str:
    """Decode ASCII characters encoded via Unicode Tags (U+E0020..U+E007E)."""
    decoded: list[str] = []
    for ch in line:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - 0xE0000))
    return "".join(decoded)[:120]


def _escape_invisible(line: str, limit: int = 120) -> str:
    """Render invisible codepoints visibly as \\uXXXX / \\UXXXXXXXX for safe display."""
    out: list[str] = []
    for ch in line:
        cp = ord(ch)
        if (
            cp in BIDI_CONTROL_CHARS
            or cp in ZERO_WIDTH_CHARS
            or TAG_BLOCK_START <= cp <= TAG_BLOCK_END
        ):
            if cp <= 0xFFFF:
                out.append(f"\\u{cp:04X}")
            else:
                out.append(f"\\U{cp:08X}")
        else:
            out.append(ch)
        if len("".join(out)) >= limit:
            break
    return "".join(out)[:limit]


def scan_unicode_stealth(content: str, file_path: str) -> list[Finding]:
    """Scan text content for Trojan Source Bidi, zero-width, and Unicode Tag characters."""
    findings: list[Finding] = []
    lines = content.splitlines()

    for line_no, line in enumerate(lines, start=1):
        bidi_cols: list[tuple[int, int]] = []
        zw_cols: list[tuple[int, int]] = []
        tag_cols: list[tuple[int, int]] = []

        for col_no, ch in enumerate(line, start=1):
            cp = ord(ch)
            if cp in BIDI_CONTROL_CHARS:
                bidi_cols.append((col_no, cp))
            elif cp in ZERO_WIDTH_CHARS:
                # Ignore legitimate UTF-8 BOM at very beginning of file.
                if cp == 0xFEFF and line_no == 1 and col_no == 1:
                    continue
                zw_cols.append((col_no, cp))
            elif TAG_BLOCK_START <= cp <= TAG_BLOCK_END:
                tag_cols.append((col_no, cp))

        if bidi_cols:
            meta = _META_BY_ID["AG001"]
            codes = ", ".join(sorted({f"U+{cp:04X}" for _, cp in bidi_cols}))
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=f"Found {len(bidi_cols)} bidirectional control character(s) ({codes}).",
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=bidi_cols[0][0],
                    snippet=_escape_invisible(line),
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

        if zw_cols:
            meta = _META_BY_ID["AG002"]
            codes = ", ".join(sorted({f"U+{cp:04X}" for _, cp in zw_cols}))
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=f"Found {len(zw_cols)} invisible zero-width character(s) ({codes}).",
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=zw_cols[0][0],
                    snippet=_escape_invisible(line),
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

        if tag_cols:
            meta = _META_BY_ID["AG003"]
            decoded = _decode_tag_payload(line)
            detail = f" Decoded hidden ASCII: {decoded!r}" if decoded else ""
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=(
                        f"Found {len(tag_cols)} Unicode Tag character(s) "
                        f"(U+E0000-U+E007F).{detail}"
                    ),
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=tag_cols[0][0],
                    snippet=_escape_invisible(line),
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

        # AG004: Mixed-script homoglyph spoofing within a single token/hostname
        for token_match in _MIXED_SCRIPT_TOKEN_RE.finditer(line):
            token = token_match.group(0)
            has_latin = bool(_HAS_LATIN_RE.search(token))
            has_cyr = bool(_HAS_CYRILLIC_RE.search(token))
            has_greek = bool(_HAS_GREEK_RE.search(token))
            if has_latin and (has_cyr or has_greek):
                meta = _META_BY_ID["AG004"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"Token {token!r} mixes Latin and Cyrillic/Greek scripts "
                            "(possible homoglyph spoofing)."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=token_match.start() + 1,
                        snippet=line.strip()[:120],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
                break

    return findings

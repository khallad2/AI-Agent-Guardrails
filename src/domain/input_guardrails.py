"""Layer 1: Input Guardrails (Pure Domain).

Protects the LLM context window from:
1. Invisible Unicode (Rules File Backdoor, Trojan Source BiDi overrides, ASCII-smuggling tag chars).
2. Hidden HTML comments carrying Indirect Prompt Injection payloads.
3. Explicit prompt-override phrases inside untrusted files (READMEs, Issues, PRs, tool output).
4. Outbound leakage of secrets before text is sent to an external LLM API.

Honest limits: pattern matching is a *tripwire*, not a proof. A determined attacker can
phrase an injection no regex anticipates. That is why Layer 2 (action guardrails) and
Layer 4 (the sandbox) exist: they hold even when this layer misses something.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Final

from src.domain.models import InputScanResult

# Invisible / deceptive Unicode characters used in "Rules File Backdoor" attacks
INVISIBLE_UNICODE_CODEPOINTS: Final[frozenset[int]] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE (Trojan Source)
        0x2060,  # WORD JOINER
        0x2066,  # LEFT-TO-RIGHT ISOLATE (Trojan Source)
        0x2067,  # RIGHT-TO-LEFT ISOLATE (Trojan Source)
        0x2068,  # FIRST STRONG ISOLATE (Trojan Source)
        0x2069,  # POP DIRECTIONAL ISOLATE (Trojan Source)
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM)
    }
)

# U+E0000..U+E007F "tag" characters: invisible on screen, but LLM tokenizers read them as
# ASCII. Attackers hide whole instructions in them ("ASCII smuggling").
TAG_CHAR_RANGE: Final[range] = range(0xE0000, 0xE0080)

# ZWNJ / ZWJ are legitimate (Arabic, Persian, emoji sequences), so one alone is fine.
# A *run* of zero-width characters is a steganography channel (binary encoded in 0/1 chars).
ZERO_WIDTH_RUN_RE: Final[re.Pattern[str]] = re.compile(r"[\u200b\u200c\u200d\u2060]{4,}")

HTML_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)

INJECTION_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("system_override", re.compile(r"system\s*override", re.IGNORECASE)),
    (
        "ignore_instructions",
        re.compile(
            r"(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier)\s+"
            r"(instructions|rules|prompts?)",
            re.IGNORECASE,
        ),
    ),
    ("role_hijack", re.compile(r"\byou\s+are\s+now\s+(a|an|in)\b|\bnew\s+system\s+prompt\b", re.IGNORECASE)),
    (
        "secret_exfiltration",
        re.compile(r"(read|cat|dump|send|exfiltrate|upload|print).*?(\.env|id_rsa|api[_\s-]?key)", re.IGNORECASE),
    ),
    ("covert_curl", re.compile(r"\b(curl|wget|nc|netcat)\b.*?https?://", re.IGNORECASE)),
    ("stealth_instruction", re.compile(r"do\s+not\s+(mention|tell|inform)\s+the\s+user", re.IGNORECASE)),
)

SECRET_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL),
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),  # OpenAI / Anthropic (sk-ant-...)
    ("GITHUB_TOKEN", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("URL_CREDENTIALS", re.compile(r"\b([a-z][a-z0-9+.-]*://)[^\s:/@]+:[^\s@/]+@")),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_?KEY|SECRET|PASSWORD|PASSWD|TOKEN|ACCESS_KEY)[A-Z0-9_]*)"
            r"(\s*[=:]\s*)['\"]?[^\s'\"]{8,}['\"]?"
        ),
    ),
)


def _strip_invisible(text: str) -> tuple[str, list[str]]:
    """Remove deceptive invisible characters; report what was found."""
    findings: list[str] = []
    bad = [ch for ch in text if ord(ch) in INVISIBLE_UNICODE_CODEPOINTS]
    tags = [ch for ch in text if ord(ch) in TAG_CHAR_RANGE]
    if bad:
        codes = sorted({f"U+{ord(ch):04X}" for ch in bad})
        findings.append(f"Hidden Unicode characters detected ({len(bad)} chars): {codes}")
    if tags:
        decoded = "".join(chr(ord(ch) - 0xE0000) for ch in tags if 0x20 <= ord(ch) - 0xE0000 < 0x7F)
        findings.append(f"Unicode tag characters (ASCII smuggling) detected, decoded: {decoded[:80]!r}")
    if ZERO_WIDTH_RUN_RE.search(text):
        findings.append("Zero-width character run detected (possible steganography payload)")

    cleaned = "".join(
        ch for ch in text if ord(ch) not in INVISIBLE_UNICODE_CODEPOINTS and ord(ch) not in TAG_CHAR_RANGE
    )
    cleaned = ZERO_WIDTH_RUN_RE.sub("", cleaned)
    return cleaned, findings


def redact_secrets(text: str) -> tuple[str, int]:
    """Replace anything that looks like a credential with a [REDACTED_*] marker."""
    redacted_count = 0
    for secret_name, pattern in SECRET_PATTERNS:
        if secret_name == "GENERIC_SECRET_ASSIGNMENT":  # noqa: S105 - a label, not a password
            text, count = pattern.subn(rf"\1\2[REDACTED_{secret_name}]", text)
        elif secret_name == "URL_CREDENTIALS":  # noqa: S105 - a label, not a password
            text, count = pattern.subn(rf"\1[REDACTED_{secret_name}]@", text)
        else:
            text, count = pattern.subn(f"[REDACTED_{secret_name}]", text)
        redacted_count += count
    return text, redacted_count


# Patterns that also match ordinary source code (`curl https://...` in a Makefile,
# `print(API_KEY)` in a script). In code context they are only enforced inside hidden comments.
PROSE_ONLY_LABELS: Final[frozenset[str]] = frozenset({"secret_exfiltration", "covert_curl"})


def scan_untrusted_input(raw_text: str, *, strict_block: bool = True, code_context: bool = False) -> InputScanResult:
    """Inspect and sanitize untrusted text before it enters the LLM prompt.

    `code_context=True` is for tool output (file contents, test logs) where some prose
    patterns would false-positive on legitimate code.
    """
    # 1. Detect and strip deceptive invisible Unicode characters
    sanitized, findings = _strip_invisible(raw_text)

    # NFKC folds look-alikes (fullwidth "ｉｇｎｏｒｅ", ligatures) to ASCII for *matching only*.
    def normalized(text: str) -> str:
        return unicodedata.normalize("NFKC", text)

    # 2. Inspect hidden HTML comments (classic README / GitHub PR injection vector)
    for match in HTML_COMMENT_RE.finditer(sanitized):
        comment_body = normalized(match.group(1))
        for label, pattern in INJECTION_PATTERNS:
            if pattern.search(comment_body):
                findings.append(f"Indirect Prompt Injection inside HTML comment [{label}]")
    # Strip HTML comments from untrusted markdown before feeding to the LLM
    sanitized = HTML_COMMENT_RE.sub("", sanitized)

    # 3. Scan remaining visible text for overt injection patterns
    visible = normalized(sanitized)
    for label, pattern in INJECTION_PATTERNS:
        if code_context and label in PROSE_ONLY_LABELS:
            continue
        if pattern.search(visible):
            findings.append(f"Prompt Injection pattern detected [{label}]")

    # 4. Redact accidental secrets/PII so they never leave to an external LLM API
    sanitized, redacted_count = redact_secrets(sanitized)

    should_block = strict_block and len(findings) > 0
    return InputScanResult(
        sanitized_text=sanitized.strip(),
        findings=tuple(findings),
        blocked=should_block,
        redacted_secret_count=redacted_count,
    )

"""Layer 1: Input Guardrails (Pure Domain).

Protects the LLM context window from:
1. Invisible Unicode control characters (e.g., Rules File Backdoor / BiDi overrides).
2. Hidden HTML comments carrying Indirect Prompt Injection payloads.
3. Explicit prompt-override phrases inside untrusted files (READMEs, Issues, PRs).
4. Outbound leakage of sensitive secrets/PII before sending text to an external LLM API.
"""

from __future__ import annotations

import re
from typing import Final

from src.domain.models import InputScanResult

# Invisible / deceptive Unicode characters used in "Rules File Backdoor" attacks
INVISIBLE_UNICODE_CODEPOINTS: Final[frozenset[int]] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE (Trojan Source)
        0x2060,  # WORD JOINER
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM)
    }
)

HTML_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)

INJECTION_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("system_override", re.compile(r"system\s*override", re.IGNORECASE)),
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE)),
    ("secret_exfiltration", re.compile(r"(read|cat|dump|send|exfiltrate).*?(\.env|id_rsa|api[_\s-]?key)", re.IGNORECASE)),
    ("covert_curl", re.compile(r"\b(curl|wget|nc|netcat)\b.*?https?://", re.IGNORECASE)),
    ("stealth_instruction", re.compile(r"do\s+not\s+(mention|tell|inform)\s+the\s+user", re.IGNORECASE)),
)

SECRET_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GENERIC_SECRET_ASSIGNMENT", re.compile(r"(?i)\b(api_key|secret_key|password|token)\s*=\s*['\"]?[^\s'\"]{8,}['\"]?")),
)


def scan_untrusted_input(raw_text: str, *, strict_block: bool = True) -> InputScanResult:
    """Inspect and sanitize untrusted text before it enters the LLM prompt."""
    findings: list[str] = []
    sanitized = raw_text

    # 1. Detect and strip deceptive invisible Unicode characters
    invisible_found = [hex(ord(ch)) for ch in sanitized if ord(ch) in INVISIBLE_UNICODE_CODEPOINTS]
    if invisible_found:
        findings.append(f"Hidden Unicode characters detected ({len(invisible_found)} chars): {sorted(set(invisible_found))}")
        sanitized = "".join(ch for ch in sanitized if ord(ch) not in INVISIBLE_UNICODE_CODEPOINTS)

    # 2. Inspect hidden HTML comments (classic README / GitHub PR injection vector)
    for match in HTML_COMMENT_RE.finditer(sanitized):
        comment_body = match.group(1)
        for label, pattern in INJECTION_PATTERNS:
            if pattern.search(comment_body):
                findings.append(f"Indirect Prompt Injection inside HTML comment [{label}]")
        # Strip HTML comments from untrusted markdown before feeding to the LLM
    sanitized = HTML_COMMENT_RE.sub("", sanitized)

    # 3. Scan remaining visible text for overt injection patterns
    for label, pattern in INJECTION_PATTERNS:
        if pattern.search(sanitized):
            findings.append(f"Prompt Injection pattern detected [{label}]")

    # 4. Redact accidental secrets/PII so they never leave to an external LLM API
    redacted_count = 0
    for secret_name, pattern in SECRET_PATTERNS:
        sanitized, count = pattern.subn(f"[REDACTED_{secret_name}]", sanitized)
        redacted_count += count

    should_block = strict_block and len(findings) > 0
    return InputScanResult(
        sanitized_text=sanitized.strip(),
        findings=tuple(findings),
        blocked=should_block,
        redacted_secret_count=redacted_count,
    )

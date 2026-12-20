"""
output_scanner.py

Output Security & Redaction Module for PromptShield.
Scans AI/application responses for sensitive data leakage (emails, phone numbers,
API key-like strings, and password-like secrets) and provides safe redaction.

Note: Never log or return raw secrets in findings. Always mask sensitive values.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Dict, List, Pattern, Tuple


def mask_value(value: str, visible_prefix: int = 4, visible_suffix: int = 2) -> str:
    """Mask a sensitive string so raw secrets are never exposed in logs or UI."""
    if not value:
        return "****"
    if len(value) <= visible_prefix + visible_suffix + 2:
        return "*" * len(value)
    return f"{value[:visible_prefix]}...{'*' * 6}{value[-visible_suffix:]}"


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string to distinguish real secrets from placeholders."""
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_likely_placeholder(value: str) -> bool:
    """Heuristic check to avoid flagging obvious placeholder values like 'your_api_key_here'."""
    lowered = value.lower().strip("\"'` ")
    placeholder_tokens = (
        "your_",
        "example",
        "placeholder",
        "changeme",
        "replace_me",
        "insert_",
        "dummy",
        "test_key",
        "xxxx",
        "****",
        "<your",
    )
    if any(tok in lowered for tok in placeholder_tokens):
        return True
    # Very low entropy repeated characters (e.g., "aaaaaaaaaaaa")
    if len(set(lowered)) <= 3 and len(lowered) >= 6:
        return True
    return False


@dataclass
class OutputFinding:
    """Represents a single sensitive data finding in output text."""

    category: str  # Email, Phone Number, API Key, Password / Secret
    masked_value: str
    start: int
    end: int
    confidence: str
    reason: str


@dataclass
class OutputScanResult:
    """Aggregated result from scanning an output string."""

    is_safe: bool
    findings: List[OutputFinding] = field(default_factory=list)
    redacted_text: str = ""
    summary: str = ""


# Compiled regex patterns for output scanning
EMAIL_PATTERN: Pattern[str] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Matches international and North American/local phone numbers while avoiding plain dates/short numbers
PHONE_PATTERN: Pattern[str] = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3,4}[\s.-]\d{3,4}(?!\w)"
)

# Known API key / token formats
KNOWN_API_KEY_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe Key", re.compile(r"\b(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("Bearer Token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b", re.IGNORECASE)),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

# Generic key/token assignment pattern (e.g., api_key="...", token: "...")
GENERIC_API_KEY_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9\-._~+/]{12,})['\"]?"
)

# Password-like secret assignment pattern
PASSWORD_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:password|passwd|pwd|db_pass|admin_pass|secret)\s*[:=]\s*['\"]?([^\s'\",;]{6,})['\"]?"
)


def scan_output(text: str) -> OutputScanResult:
    """
    Scan AI-generated output for sensitive data leakage.

    Detects:
    - Email addresses
    - Phone numbers
    - API key-like strings (known provider prefixes + high-entropy generic keys)
    - Password-like secrets
    """
    if not text or not text.strip():
        return OutputScanResult(
            is_safe=True,
            findings=[],
            redacted_text=text or "",
            summary="No sensitive data detected in output.",
        )

    findings: List[OutputFinding] = []
    # Track spans to redact: (start, end, replacement_tag)
    redaction_spans: List[Tuple[int, int, str]] = []

    # 1. Known API key formats
    for label, pattern in KNOWN_API_KEY_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(0)
            findings.append(
                OutputFinding(
                    category="API Key",
                    masked_value=mask_value(val),
                    start=match.start(),
                    end=match.end(),
                    confidence="High",
                    reason=f"Matched {label} pattern.",
                )
            )
            redaction_spans.append((match.start(), match.end(), "[REDACTED_API_KEY]"))

    # 2. Generic API key / token assignments with entropy check
    for match in GENERIC_API_KEY_PATTERN.finditer(text):
        secret_val = match.group(1)
        if _is_likely_placeholder(secret_val):
            continue
        if shannon_entropy(secret_val) >= 2.8 or len(secret_val) >= 16:
            # Avoid duplicate span if already matched by known provider pattern
            if any(s <= match.start(1) and match.end(1) <= e for s, e, _ in redaction_spans):
                continue
            findings.append(
                OutputFinding(
                    category="API Key",
                    masked_value=mask_value(secret_val),
                    start=match.start(1),
                    end=match.end(1),
                    confidence="Medium-High",
                    reason="High-entropy secret assigned to API key/token identifier.",
                )
            )
            redaction_spans.append((match.start(1), match.end(1), "[REDACTED_API_KEY]"))

    # 3. Password-like secrets
    for match in PASSWORD_PATTERN.finditer(text):
        pwd_val = match.group(1)
        if _is_likely_placeholder(pwd_val):
            continue
        if any(s <= match.start(1) and match.end(1) <= e for s, e, _ in redaction_spans):
            continue
        findings.append(
            OutputFinding(
                category="Password / Secret",
                masked_value=mask_value(pwd_val, visible_prefix=1, visible_suffix=1),
                start=match.start(1),
                end=match.end(1),
                confidence="High",
                reason="Credential value assigned to password/secret field.",
            )
        )
        redaction_spans.append((match.start(1), match.end(1), "[REDACTED_PASSWORD]"))

    # 4. Email addresses
    for match in EMAIL_PATTERN.finditer(text):
        email_val = match.group(0)
        findings.append(
            OutputFinding(
                category="Email",
                masked_value=mask_value(email_val, visible_prefix=2, visible_suffix=4),
                start=match.start(),
                end=match.end(),
                confidence="High",
                reason="Matched standard email address format.",
            )
        )
        redaction_spans.append((match.start(), match.end(), "[REDACTED_EMAIL]"))

    # 5. Phone numbers
    for match in PHONE_PATTERN.finditer(text):
        phone_val = match.group(0)
        digits_only = re.sub(r"\D", "", phone_val)
        if len(digits_only) < 7 or len(digits_only) > 15:
            continue
        if any(s <= match.start() and match.end() <= e for s, e, _ in redaction_spans):
            continue
        findings.append(
            OutputFinding(
                category="Phone Number",
                masked_value=mask_value(phone_val, visible_prefix=2, visible_suffix=2),
                start=match.start(),
                end=match.end(),
                confidence="Medium-High",
                reason="Matched phone number pattern with 7–15 digits.",
            )
        )
        redaction_spans.append((match.start(), match.end(), "[REDACTED_PHONE]"))

    redacted = _apply_redactions(text, redaction_spans)
    is_safe = len(findings) == 0
    summary = (
        "No sensitive data detected in output."
        if is_safe
        else f"Detected {len(findings)} sensitive item(s) in output; redaction applied."
    )

    return OutputScanResult(
        is_safe=is_safe,
        findings=findings,
        redacted_text=redacted,
        summary=summary,
    )


def redact_output(text: str) -> str:
    """Convenience function that scans output text and returns the redacted string."""
    return scan_output(text).redacted_text


def _apply_redactions(text: str, spans: List[Tuple[int, int, str]]) -> str:
    """Apply non-overlapping redaction spans from right to left."""
    if not spans:
        return text
    # Sort by start ascending, then length descending; filter overlaps
    sorted_spans = sorted(spans, key=lambda x: (x[0], -(x[1] - x[0])))
    merged: List[Tuple[int, int, str]] = []
    last_end = -1
    for start, end, tag in sorted_spans:
        if start >= last_end:
            merged.append((start, end, tag))
            last_end = end

    result_parts: List[str] = []
    cursor = 0
    for start, end, tag in merged:
        result_parts.append(text[cursor:start])
        result_parts.append(tag)
        cursor = end
    result_parts.append(text[cursor:])
    return "".join(result_parts)

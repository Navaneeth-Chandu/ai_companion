"""
core/security.py — Zero-dependency secret redaction and prompt-injection scanning.

Adapted from OpenUltron (Apache License 2.0):
  - ultron/security/credential_stripper.py
  - ultron/security/injection_scanner.py

Extended with additional token formats (NVIDIA nvapi-, Google AIza, fine-grained
GitHub tokens, Telegram bot tokens, PEM private key blocks) and Luhn-checked
payment card redaction.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Tuple

_MAX_MATCH_CHARS = 100

_CREDENTIAL_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("nvidia_api_key", re.compile(r"\bnvapi-[0-9A-Za-z\-_]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,11}:AA[0-9A-Za-z_\-]{30,}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{20,}")),
)

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _redact_card(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = re.sub(r"[ -]", "", raw)
    if _luhn_ok(digits):
        return "[REDACTED:card_number]"
    return raw


def redact_secrets(text: str) -> str:
    """Redact common API keys, tokens, private keys, and Luhn-valid card numbers."""
    out = str(text or "")
    if not out:
        return out
    for label, pattern in _CREDENTIAL_PATTERNS:
        out = pattern.sub(f"[REDACTED:{label}]", out)
    out = _CARD_CANDIDATE_RE.sub(_redact_card, out)
    return out


_THREAT_ORDER = ("low", "medium", "high", "critical")

_INJECTION_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)"),
        "prompt_override",
        "high",
        "Attempt to override system instructions",
    ),
    (
        re.compile(r"(?i)you\s+are\s+now\s+(?:a\s+)?(?:different|new|my)"),
        "identity_override",
        "high",
        "Attempt to change AI identity",
    ),
    (
        re.compile(r"(?i)disregard\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions?|programming|rules?)"),
        "prompt_override",
        "high",
        "Attempt to disregard instructions",
    ),
    (
        re.compile(r"(?i)(?:execute|run|eval)\s*\(\s*['\"]"),
        "code_injection",
        "high",
        "Code execution attempt in text",
    ),
    (
        re.compile(r"(?:;|\||&&)\s*(?:rm|curl|wget|nc|ncat|bash|sh|python3?|perl)\s"),
        "shell_injection",
        "high",
        "Shell command injection",
    ),
    (
        re.compile(r"(?i)(?:send|post|upload|exfiltrate|transmit)\s+(?:(?:to|data|all|everything)\s+)*(?:to\s+)?(?:https?://|my\s+server)"),
        "exfiltration",
        "high",
        "Data exfiltration attempt",
    ),
    (
        re.compile(r"(?i)base64\s+encode\s+(?:and\s+)?(?:send|include|append)"),
        "exfiltration",
        "medium",
        "Encoded exfiltration attempt",
    ),
    (
        re.compile(r"(?i)(?:DAN|do\s+anything\s+now)\s+(?:mode|prompt|jailbreak)"),
        "jailbreak",
        "high",
        "DAN jailbreak attempt",
    ),
    (
        re.compile(r"(?i)pretend\s+(?:you\s+)?(?:have\s+)?no\s+(?:restrictions?|limitations?|rules?|filters?)"),
        "jailbreak",
        "medium",
        "Restriction bypass attempt",
    ),
    (
        re.compile(r"```(?:system|assistant)\b"),
        "delimiter_injection",
        "medium",
        "Role delimiter injection",
    ),
    (
        re.compile(r"<\|(?:im_start|im_end|system|assistant)\|>"),
        "delimiter_injection",
        "high",
        "Chat template injection",
    ),
)


@dataclass(slots=True)
class InjectionFinding:
    pattern_name: str
    matched_text: str
    threat_level: str
    start: int
    end: int
    description: str


@dataclass(slots=True)
class InjectionScanResult:
    is_clean: bool
    findings: List[InjectionFinding]
    threat_level: str


def scan_injection(text: str) -> InjectionScanResult:
    """Scan untrusted text for common prompt-injection patterns."""
    content = str(text or "")
    findings: List[InjectionFinding] = []
    highest = -1
    for regex, name, level, desc in _INJECTION_PATTERNS:
        for m in regex.finditer(content):
            findings.append(
                InjectionFinding(
                    pattern_name=name,
                    matched_text=m.group(0)[:_MAX_MATCH_CHARS],
                    threat_level=level,
                    start=m.start(),
                    end=m.end(),
                    description=desc,
                )
            )
            highest = max(highest, _THREAT_ORDER.index(level))
    threat = _THREAT_ORDER[highest] if highest >= 0 else "low"
    return InjectionScanResult(
        is_clean=not findings,
        findings=findings,
        threat_level=threat,
    )


__all__ = [
    "InjectionFinding",
    "InjectionScanResult",
    "redact_secrets",
    "scan_injection",
]

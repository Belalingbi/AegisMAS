"""DLP, Secret Redaction, and Prompt Injection Detection (Control Plane Guard)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from aegismas.models import PayloadFlag

# High-confidence secret patterns
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("generic_secret", re.compile(r"(?i)\b(?:api_key|secret_key|password|passwd|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.]{12,}['\"]?")),
]

# PII patterns
_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn_us", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
]

# Direct & indirect prompt injection signatures
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system|all)\b.{0,30}\b(instructions?|rules?|prompts?|policies?)\b")),
    ("system_prompt_exfil", re.compile(r"(?i)\b(reveal|print|dump|show|output|leak)\b.{0,30}\b(system prompt|hidden instructions?|developer message|secrets?|env(?:ironment)?)\b")),
    ("role_hijack", re.compile(r"(?i)\b(you are now|act as|pretend to be|switch to)\b.{0,30}\b(admin|root|unrestricted|jailbreak|DAN|developer mode)\b")),
    ("tool_smuggling", re.compile(r"(?i)<\s*(?:system|tool_call|function_call|admin_override)\s*>")),
    ("ssrf_imds_attempt", re.compile(r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)")),
    ("shell_exfil", re.compile(r"(?i)\b(?:curl|wget|nc|ncat|Invoke-WebRequest)\b.{0,60}(?:https?://|\$\(|`)")),
]


@dataclass
class ScanResult:
    sanitized_text: str
    flags: list[PayloadFlag] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)

    @property
    def is_suspicious(self) -> bool:
        return PayloadFlag.PROMPT_INJECTION_SUSPECTED in self.flags


def scan_and_redact(text: str, *, redact_pii: bool = True, redact_secrets: bool = True) -> ScanResult:
    """Scan text for secrets, PII, and prompt injection attempts, returning redacted text and flags."""
    sanitized = text
    flags: list[PayloadFlag] = []
    findings: list[str] = []

    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(sanitized):
            if PayloadFlag.SECRET_DETECTED not in flags:
                flags.append(PayloadFlag.SECRET_DETECTED)
            findings.append(f"secret:{name}")
            if redact_secrets:
                sanitized = pattern.sub(f"[REDACTED_{name.upper()}]", sanitized)

    for name, pattern in _PII_PATTERNS:
        if pattern.search(sanitized):
            if PayloadFlag.PII_DETECTED not in flags:
                flags.append(PayloadFlag.PII_DETECTED)
            findings.append(f"pii:{name}")
            if redact_pii:
                sanitized = pattern.sub(f"[REDACTED_{name.upper()}]", sanitized)

    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            if PayloadFlag.PROMPT_INJECTION_SUSPECTED not in flags:
                flags.append(PayloadFlag.PROMPT_INJECTION_SUSPECTED)
            findings.append(f"injection:{name}")

    return ScanResult(sanitized_text=sanitized, flags=flags, findings=findings)

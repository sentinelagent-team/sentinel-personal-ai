"""Secret redaction helpers for audit records, logs, and API responses."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "credential",
    "private_key",
    "encryption_key",
    "cookie",
)

_TOKEN_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{6,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"\b(ghp_[A-Za-z0-9]{12,})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z\-_]{16,})\b"),
    re.compile(r"(bot)\d{6,12}:[A-Za-z0-9_-]{20,}\b", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9_])\d{6,12}:[A-Za-z0-9_-]{20,}\b"),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    re.compile(r"([?&](?:access_token|refresh_token|api_key|token|secret)=)([^&\s]+)", re.IGNORECASE),
    re.compile(r"((?:password|secret|token|api_key)\s*[=:]\s*)([^\s,;'\"]+)", re.IGNORECASE),
)


def redact_text(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Mask common credential patterns and explicit secret strings inside text."""
    if not text:
        return text
    masked = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            masked = masked.replace(secret, REDACTED)
    masked = _TOKEN_PATTERNS[0].sub(rf"\1{REDACTED}", masked)
    masked = _TOKEN_PATTERNS[1].sub(REDACTED, masked)
    masked = _TOKEN_PATTERNS[2].sub(REDACTED, masked)
    masked = _TOKEN_PATTERNS[3].sub(REDACTED, masked)
    masked = _TOKEN_PATTERNS[4].sub(rf"\1{REDACTED}", masked)
    masked = _TOKEN_PATTERNS[5].sub(REDACTED, masked)
    masked = _TOKEN_PATTERNS[6].sub(REDACTED, masked)
    masked = _TOKEN_PATTERNS[7].sub(rf"\1{REDACTED}", masked)
    masked = _TOKEN_PATTERNS[8].sub(rf"\1{REDACTED}", masked)
    return masked


def redact_data(value: Any, *, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact sensitive fields in nested mappings, sequences, and strings."""
    secret_list = tuple(s for s in extra_secrets if isinstance(s, str) and len(s) >= 4)
    if isinstance(value, str):
        return redact_text(value, extra_secrets=secret_list)
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lowered = key_str.lower()
            if any(part in lowered for part in _SENSITIVE_KEY_PARTS):
                sanitized[key_str] = REDACTED if v not in (None, "") else v
            else:
                sanitized[key_str] = redact_data(v, extra_secrets=secret_list)
        return sanitized
    if isinstance(value, list):
        return [redact_data(item, extra_secrets=secret_list) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_data(item, extra_secrets=secret_list) for item in value)
    return value


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips secrets from log messages and args."""

    def __init__(self, secrets_provider: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets_provider if isinstance(s, str) and len(s) >= 4)

    def update_secrets(self, secrets_iter: Iterable[str]) -> None:
        self._secrets = tuple(s for s in secrets_iter if isinstance(s, str) and len(s) >= 4)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg, extra_secrets=self._secrets)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_data(arg, extra_secrets=self._secrets) for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = redact_data(record.args, extra_secrets=self._secrets)
        return True

"""Shared typed error hierarchy and safe HTTP helpers for external connectors."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import httpx


class ConnectorError(RuntimeError):
    """Base error for external provider connectors."""


class ConnectorAuthenticationError(ConnectorError):
    """Raised when credentials or OAuth tokens are missing, expired, or rejected."""


class ConnectorPermissionError(ConnectorError):
    """Raised on HTTP 403 / insufficient scopes or missing target permissions."""


class ConnectorNotFoundError(ConnectorError):
    """Raised when a remote message, draft, attachment, or chat is missing (404)."""


class ConnectorResponseError(ConnectorError):
    """Raised on malformed, non-JSON, or schema-invalid responses from a provider."""


class ConnectorTransientError(ConnectorError):
    """Retryable transient connector error (5xx, timeout, transport failure)."""


class ConnectorRateLimitError(ConnectorTransientError):
    """Provider HTTP 429 rate-limit response carrying retry_after_seconds."""

    def __init__(self, retry_after_seconds: float, message: str = "Rate limit exceeded") -> None:
        super().__init__(message)
        self.retry_after_seconds = max(0.05, float(retry_after_seconds))


def scrub_secret_text(raw: str, secrets: Iterable[str | None] = ()) -> str:
    """Remove sensitive tokens/URLs from connector error messages."""
    cleaned = str(raw)
    for secret in secrets:
        if secret and len(secret) >= 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def parse_retry_after(resp: httpx.Response, *, default: float = 1.0) -> float:
    """Extract retry-after delay (seconds) from HTTP header or JSON error payload."""
    header_val = resp.headers.get("Retry-After")
    if header_val is not None:
        try:
            return max(0.05, float(header_val.strip()))
        except ValueError:
            pass
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            params = payload.get("parameters")
            if isinstance(params, dict) and params.get("retry_after") is not None:
                return max(0.05, float(params["retry_after"]))
            err = payload.get("error")
            if isinstance(err, dict) and err.get("retryAfter") is not None:
                return max(0.05, float(err["retryAfter"]))
    except Exception:
        pass
    return max(0.05, float(default))


def parse_json_object(
    resp: httpx.Response,
    *,
    provider: str,
    allow_empty: bool = False,
) -> dict[str, Any]:
    """Parse HTTP JSON body as a dict, raising ConnectorResponseError on malformed output."""
    if allow_empty and not resp.content.strip():
        return {}
    try:
        data = resp.json()
    except Exception as exc:
        raise ConnectorResponseError(f"{provider} returned non-JSON response (HTTP {resp.status_code})") from exc
    if not isinstance(data, dict):
        raise ConnectorResponseError(f"{provider} returned non-object JSON payload")
    return data

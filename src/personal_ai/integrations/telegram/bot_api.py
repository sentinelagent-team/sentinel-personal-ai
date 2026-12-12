"""Official Telegram Bot API HTTP transport supporting long polling, messages, and inline keyboards."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import httpx

from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorNotFoundError,
    ConnectorPermissionError,
    ConnectorResponseError,
    parse_json_object,
    parse_retry_after,
    scrub_secret_text,
)
from personal_ai.integrations.messaging.providers import (
    MessagingRateLimitError,
    MessagingTransientError,
)


def split_telegram_text(text: str, *, max_len: int = 3900) -> list[str]:
    """Split long responses into Telegram-safe chunks below the 4096-character API limit."""
    cleaned = (text or "").strip() or "(empty response)"
    if len(cleaned) <= max_len:
        return [cleaned]
    chunks: list[str] = []
    remaining = cleaned
    while remaining:
        if len(remaining) <= max_len:
            chunks.append(remaining)
            break
        split_at = remaining.rfind("\n", 0, max_len)
        if split_at < max_len // 3:
            split_at = max_len
        chunks.append(remaining[:split_at].rstrip())
        remaining = remaining[split_at:].lstrip()
    return [c for c in chunks if c]


class TelegramBotApiClient:
    """Thin, secret-redacting client for official Telegram Bot API HTTPS methods."""

    def __init__(
        self,
        *,
        bot_token: str | None,
        webhook_secret: str | None = None,
        request_timeout_sec: float = 35.0,
        transport: httpx.BaseTransport | None = None,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self._bot_token = (bot_token or "").strip()
        self._webhook_secret = (webhook_secret or "").strip()
        self._extra_secrets = tuple(s for s in extra_secrets if isinstance(s, str) and len(s) >= 4)
        self._base_url = (
            f"https://api.telegram.org/bot{self._bot_token}"
            if self._bot_token
            else "https://api.telegram.org"
        )
        self._client = httpx.Client(
            base_url=self._base_url,
            timeout=httpx.Timeout(request_timeout_sec, connect=5.0),
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    @property
    def has_valid_token_format(self) -> bool:
        return bool(
            self._bot_token
            and ":" in self._bot_token
            and not any(ch.isspace() for ch in self._bot_token)
        )

    def _scrub(self, text: str) -> str:
        return scrub_secret_text(
            text,
            (
                self._bot_token,
                self._webhook_secret,
                self._base_url,
                *self._extra_secrets,
            ),
        )

    def _require_token(self) -> str:
        if not self._bot_token:
            raise ConnectorAuthenticationError("TELEGRAM_BOT_TOKEN is not configured")
        if not self.has_valid_token_format:
            raise ConnectorAuthenticationError("Configured TELEGRAM_BOT_TOKEN format is invalid")
        return self._bot_token

    def _request(
        self,
        method: str,
        endpoint: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        timeout_sec: float | None = None,
    ) -> Any:
        self._require_token()
        try:
            resp = self._client.request(
                method,
                endpoint,
                json=json_body,
                params=params,
                timeout=timeout_sec,
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise MessagingTransientError(
                f"Telegram API {endpoint} transport error: {self._scrub(str(exc))}"
            ) from exc

        if resp.status_code == 401:
            raise ConnectorAuthenticationError(
                f"Telegram Bot API unauthorized (HTTP 401 on {endpoint})"
            )
        if resp.status_code == 403:
            raise ConnectorPermissionError(
                f"Telegram Bot API forbidden (HTTP 403 on {endpoint})"
            )
        if resp.status_code == 404:
            raise ConnectorNotFoundError(
                f"Telegram Bot API resource not found (HTTP 404 on {endpoint})"
            )
        if resp.status_code == 429:
            ra = parse_retry_after(resp)
            raise MessagingRateLimitError(
                ra, f"Telegram Bot API rate limited on {endpoint} (retry_after={ra}s)"
            )
        if resp.status_code >= 500:
            raise MessagingTransientError(
                f"Telegram Bot API server error HTTP {resp.status_code} on {endpoint}"
            )
        if resp.status_code >= 400:
            desc = ""
            try:
                err_obj = resp.json()
                if isinstance(err_obj, dict):
                    desc = str(err_obj.get("description") or "")
            except Exception:
                desc = ""
            raise ConnectorResponseError(
                f"Telegram Bot API {endpoint} rejected request (HTTP {resp.status_code})"
                + (f": {self._scrub(desc)}" if desc else "")
            )

        data = parse_json_object(resp, provider="Telegram")
        if data.get("ok") is not True:
            raise ConnectorResponseError(
                f"Telegram Bot API {endpoint} returned ok=false: "
                f"{self._scrub(str(data.get('description') or 'unknown error'))}"
            )
        return data.get("result")

    def get_me(self) -> dict[str, Any]:
        result = self._request("GET", "/getMe")
        if not isinstance(result, dict):
            raise ConnectorResponseError("Telegram getMe returned non-object result")
        return result

    def delete_webhook(self, *, drop_pending_updates: bool = False) -> bool:
        result = self._request(
            "POST",
            "/deleteWebhook",
            json_body={"drop_pending_updates": drop_pending_updates},
        )
        return bool(result)

    def set_my_commands(self, commands: list[dict[str, str]]) -> bool:
        result = self._request(
            "POST",
            "/setMyCommands",
            json_body={"commands": commands},
        )
        return bool(result)

    def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout_sec: int = 25,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "timeout": max(0, int(timeout_sec)),
            "limit": max(1, min(100, int(limit))),
            "allowed_updates": ["message", "callback_query"],
        }
        if offset is not None and offset > 0:
            payload["offset"] = int(offset)
        result = self._request(
            "POST",
            "/getUpdates",
            json_body=payload,
            timeout_sec=float(max(5, timeout_sec + 10)),
        )
        if not isinstance(result, list):
            raise ConnectorResponseError("Telegram getUpdates returned non-list result")
        return [item for item in result if isinstance(item, dict)]

    def send_message(
        self,
        *,
        chat_id: int | str,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        chunks = split_telegram_text(self._scrub(text))
        sent: list[dict[str, Any]] = []
        for idx, chunk in enumerate(chunks):
            body: dict[str, Any] = {
                "chat_id": chat_id,
                "text": chunk,
                "disable_web_page_preview": True,
            }
            if reply_markup is not None and idx == len(chunks) - 1:
                body["reply_markup"] = reply_markup
            res = self._request("POST", "/sendMessage", json_body=body)
            if isinstance(res, dict):
                sent.append(res)
        return sent

    def edit_message_text(
        self,
        *,
        chat_id: int | str,
        message_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any] | bool:
        body: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": int(message_id),
            "text": split_telegram_text(self._scrub(text))[0],
            "disable_web_page_preview": True,
        }
        if reply_markup is not None:
            body["reply_markup"] = reply_markup
        res = self._request("POST", "/editMessageText", json_body=body)
        return res if isinstance(res, (dict, bool)) else True

    def answer_callback_query(
        self,
        *,
        callback_query_id: str,
        text: str | None = None,
        show_alert: bool = False,
    ) -> bool:
        body: dict[str, Any] = {
            "callback_query_id": callback_query_id,
            "show_alert": bool(show_alert),
        }
        if text:
            body["text"] = self._scrub(text)[:190]
        res = self._request("POST", "/answerCallbackQuery", json_body=body)
        return bool(res)

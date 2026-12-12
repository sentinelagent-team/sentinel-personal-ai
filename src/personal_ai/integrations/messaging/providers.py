"""Official Messaging providers: Telegram Bot API, WhatsApp Business Cloud interface, and Mock sandbox."""

from __future__ import annotations

import hmac
import re
from abc import ABC, abstractmethod
from typing import Any
from uuid import uuid4

import httpx

from personal_ai.config.settings import Settings
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorNotFoundError,
    ConnectorPermissionError,
    ConnectorRateLimitError,
    ConnectorResponseError,
    ConnectorTransientError,
    parse_json_object,
    parse_retry_after,
    scrub_secret_text,
)
from personal_ai.schemas.security import utc_now_iso

_TG_NUMERIC_CHAT_RE = re.compile(r"^-?\d+$")
_TG_USERNAME_RE = re.compile(r"^@[A-Za-z0-9_]{5,}$")


class MessagingTransientError(ConnectorTransientError):
    """Retryable messaging provider failure (network timeout, 5xx, temporary outage)."""


class MessagingRateLimitError(ConnectorRateLimitError, MessagingTransientError):
    """Provider rate-limit (HTTP 429) response carrying retry-after seconds."""

    def __init__(self, retry_after_seconds: float, message: str = "Rate limit exceeded") -> None:
        super().__init__(retry_after_seconds, message)


class MessagingProvider(ABC):
    """Common interface for Telegram Bot API, WhatsApp Business Cloud, and local mock sandbox."""

    provider_name: str = "abstract"

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Return safe connection status without leaking bot/API tokens."""

    @abstractmethod
    def verify_webhook(self, *, headers: dict[str, str]) -> bool:
        """Verify inbound webhook authenticity cleanly."""

    @abstractmethod
    def list_conversations(self) -> list[dict[str, Any]]:
        """List visible conversations."""

    @abstractmethod
    def read_messages(self, conversation_id: str, *, limit: int = 30) -> list[dict[str, Any]]:
        """Read messages for a conversation."""

    @abstractmethod
    def search_messages(self, query: str) -> list[dict[str, Any]]:
        """Search stored messages."""

    @abstractmethod
    def send_message(
        self,
        *,
        conversation_id: str,
        text: str,
        idempotency_key: str,
        scheduled_for: str | None = None,
    ) -> dict[str, Any]:
        """Send (or schedule if supported) an approved message idempotently."""


class MockMessagingProvider(MessagingProvider):
    """SQLite-backed Telegram Bot sandbox simulation safe for local testing."""

    provider_name = "mock_telegram"

    def __init__(
        self,
        store: SQLiteStore,
        *,
        webhook_secret: str = "mock-telegram-webhook-secret",
    ) -> None:
        self._store = store
        self._conn = store.connection
        self._lock = store.lock
        self._webhook_secret = webhook_secret
        self._ensure_seeded()

    def _ensure_seeded(self) -> None:
        with self._lock:
            self._store.upsert_provider_connection(
                connection_id="messaging-telegram-sandbox",
                provider_type="mock_telegram",
                agent_id="messaging-agent",
                account_label="@sentinel_sandbox_bot",
                status="mock_ready",
                authenticated=True,
                scopes=["bot.updates", "bot.send_to_opt_in_chats"],
                metadata={"mode": "mock", "live_bot": False},
                connected_at=utc_now_iso(),
            )
            count = self._conn.execute(
                "SELECT COUNT(*) FROM messaging_conversations"
            ).fetchone()[0]
            if count == 0:
                now = utc_now_iso()
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO messaging_conversations (
                            conversation_id, provider, external_chat_id, title, last_message_at, metadata_json
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        ("tg-chat-101", "telegram", "101", "Operator Sandbox Chat", now, "{}"),
                    )
                    self._conn.execute(
                        """
                        INSERT INTO messaging_messages (
                            id, conversation_id, provider, direction, sender, body_text,
                            status, external_message_id, idempotency_key, created_at
                        ) VALUES (?, ?, ?, 'inbound', ?, ?, 'received', ?, ?, ?)
                        """,
                        (
                            "tmsg-seed-1",
                            "tg-chat-101",
                            "telegram",
                            "Operator",
                            "Please check if the nightly backup completed and send me a status update.",
                            "tg-ext-1",
                            "seed:tg-ext-1",
                            now,
                        ),
                    )

    def status(self) -> dict[str, Any]:
        return {
            "provider": self.provider_name,
            "mode": "mock",
            "connected": True,
            "authenticated": False,
            "mock_active": True,
            "bot_handle": "@sentinel_sandbox_bot",
            "note": "Telegram sandbox active. Set PERSONAL_AI_TELEGRAM_BOT_TOKEN for official Telegram Bot API.",
        }

    def verify_webhook(self, *, headers: dict[str, str]) -> bool:
        norm = {k.lower(): v for k, v in headers.items()}
        supplied = norm.get("x-telegram-bot-api-secret-token", "")
        return bool(supplied and hmac.compare_digest(supplied, self._webhook_secret))

    def record_inbound_update(self, update: dict[str, Any]) -> dict[str, Any]:
        update_id = str(update.get("update_id") or uuid4().hex[:10])
        msg = update.get("message") or {}
        chat = msg.get("chat") or {}
        chat_id = str(chat.get("id") or "101")
        conv_id = f"tg-chat-{chat_id}"
        title = str(chat.get("title") or chat.get("username") or f"Chat {chat_id}")
        sender = str((msg.get("from") or {}).get("username") or "user")
        text = str(msg.get("text") or "")
        idem = f"tg-update:{update_id}"
        now = utc_now_iso()
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT id FROM messaging_messages WHERE idempotency_key = ?", (idem,)
            ).fetchone()
            if existing is not None:
                return {"duplicate": True, "id": existing["id"], "conversation_id": conv_id}
            self._conn.execute(
                """
                INSERT INTO messaging_conversations (
                    conversation_id, provider, external_chat_id, title, last_message_at, metadata_json
                ) VALUES (?, 'telegram', ?, ?, ?, '{}')
                ON CONFLICT(conversation_id) DO UPDATE SET last_message_at = excluded.last_message_at
                """,
                (conv_id, chat_id, title, now),
            )
            mid = f"tmsg-{uuid4().hex[:12]}"
            self._conn.execute(
                """
                INSERT INTO messaging_messages (
                    id, conversation_id, provider, direction, sender, body_text,
                    status, external_message_id, idempotency_key, created_at
                ) VALUES (?, ?, 'telegram', 'inbound', ?, ?, 'received', ?, ?, ?)
                """,
                (mid, conv_id, sender, text, update_id, idem, now),
            )
        return {"duplicate": False, "id": mid, "conversation_id": conv_id}

    def list_conversations(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM messaging_conversations ORDER BY last_message_at DESC"
            ).fetchall()
        return [
            {
                "conversation_id": r["conversation_id"],
                "provider": r["provider"],
                "external_chat_id": r["external_chat_id"],
                "title": r["title"],
                "last_message_at": r["last_message_at"],
            }
            for r in rows
        ]

    def read_messages(self, conversation_id: str, *, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM messaging_messages
                WHERE conversation_id = ?
                ORDER BY created_at ASC LIMIT ?
                """,
                (conversation_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def search_messages(self, query: str) -> list[dict[str, Any]]:
        q = f"%{query.strip()}%"
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM messaging_messages WHERE body_text LIKE ? ORDER BY created_at DESC LIMIT 50",
                (q,),
            ).fetchall()
        return [dict(r) for r in rows]

    def send_message(
        self,
        *,
        conversation_id: str,
        text: str,
        idempotency_key: str,
        scheduled_for: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT * FROM messaging_messages WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            if existing is not None:
                return {"sent": True, "idempotent": True, "message": dict(existing)}
            conv = self._conn.execute(
                "SELECT conversation_id FROM messaging_conversations WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if conv is None:
                raise KeyError(f"Unknown or unauthorized conversation '{conversation_id}'")
            mid = f"tmsg-{uuid4().hex[:12]}"
            ext_id = f"mock-tg-{uuid4().hex[:10]}"
            status = "scheduled" if scheduled_for else "sent"
            self._conn.execute(
                """
                INSERT INTO messaging_messages (
                    id, conversation_id, provider, direction, sender, body_text,
                    status, external_message_id, idempotency_key, scheduled_for, created_at
                ) VALUES (?, ?, 'telegram', 'outbound', 'assistant', ?, ?, ?, ?, ?, ?)
                """,
                (mid, conversation_id, text, status, ext_id, idempotency_key, scheduled_for, now),
            )
            self._conn.execute(
                "UPDATE messaging_conversations SET last_message_at = ? WHERE conversation_id = ?",
                (now, conversation_id),
            )
            row = self._conn.execute(
                "SELECT * FROM messaging_messages WHERE id = ?", (mid,)
            ).fetchone()
        return {"sent": True, "mock": True, "message": dict(row)}


class TelegramBotProvider(MessagingProvider):
    """Official Telegram Bot API HTTP adapter with webhook token check and 429 retry handling."""

    provider_name = "telegram"

    def __init__(
        self,
        settings: Settings,
        store: SQLiteStore,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._sandbox = MockMessagingProvider(
            store, webhook_secret=settings.telegram_webhook_secret or "unset"
        )
        token = settings.telegram_bot_token or ""
        self._base_url = f"https://api.telegram.org/bot{token}" if token else "https://api.telegram.org"
        self._client = httpx.Client(base_url=self._base_url, timeout=10.0, transport=transport)

    def close(self) -> None:
        self._client.close()

    def _scrub(self, raw: str) -> str:
        return scrub_secret_text(
            raw,
            (
                self._settings.telegram_bot_token,
                self._settings.telegram_webhook_secret,
                self._base_url,
            ),
        )

    def _require_bot_token(self) -> str:
        token = (self._settings.telegram_bot_token or "").strip()
        if not token:
            raise ConnectorAuthenticationError("PERSONAL_AI_TELEGRAM_BOT_TOKEN is not configured")
        if ":" not in token or any(ch.isspace() for ch in token):
            raise ConnectorAuthenticationError("Configured Telegram bot token format is invalid")
        return token

    @staticmethod
    def _validate_chat_id(conversation_id: str) -> str:
        if not conversation_id or any(ch in conversation_id for ch in ("\r", "\n", "\x00")):
            raise ValueError("Conversation/chat ID cannot be empty or contain control characters")
        raw = conversation_id.strip()
        if not raw:
            raise ValueError("Conversation/chat ID cannot be empty")
        chat_id = raw.removeprefix("tg-chat-").strip()
        if not chat_id or (
            not _TG_NUMERIC_CHAT_RE.fullmatch(chat_id)
            and not _TG_USERNAME_RE.fullmatch(chat_id)
        ):
            raise ValueError(
                "Invalid Telegram recipient: must be numeric chat ID (or 'tg-chat-<id>') or '@username'"
            )
        return chat_id

    def verify_bot(self) -> dict[str, Any]:
        """Validate bot token authenticity via Telegram /getMe without exposing token."""
        self._require_bot_token()
        try:
            resp = self._client.get("/getMe")
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise MessagingTransientError(f"Telegram network failure: {self._scrub(str(exc))}") from exc
        if resp.status_code == 401:
            raise ConnectorAuthenticationError("Telegram bot token unauthorized or revoked (HTTP 401)")
        if resp.status_code == 403:
            raise ConnectorPermissionError("Telegram bot access forbidden (HTTP 403)")
        if resp.status_code == 429:
            ra = parse_retry_after(resp)
            raise MessagingRateLimitError(ra, f"Telegram rate limit exceeded (retry_after={ra}s)")
        if resp.status_code >= 500:
            raise MessagingTransientError(f"Telegram server error HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise ConnectorResponseError(f"Telegram getMe failed with HTTP {resp.status_code}")
        data = parse_json_object(resp, provider="Telegram")
        if data.get("ok") is not True or not isinstance(data.get("result"), dict):
            raise ConnectorResponseError("Telegram getMe returned malformed or ok=false payload")
        return data["result"]

    def status(self) -> dict[str, Any]:
        token = (self._settings.telegram_bot_token or "").strip()
        configured = bool(token)
        token_valid_shape = bool(token and ":" in token and not any(ch.isspace() for ch in token))
        return {
            "provider": "telegram",
            "mode": "bot_api",
            "configured": configured,
            "token_valid_format": token_valid_shape,
            "webhook_secret_configured": bool(self._settings.telegram_webhook_secret),
            "connected": configured,
            "authenticated": configured,
            "note": (
                "Official Telegram Bot API configured"
                if configured
                else "Not connected (set PERSONAL_AI_TELEGRAM_BOT_TOKEN)."
            ),
        }

    def verify_webhook(self, *, headers: dict[str, str]) -> bool:
        expected = self._settings.telegram_webhook_secret
        if not expected:
            return False
        norm = {k.lower(): v for k, v in headers.items()}
        supplied = norm.get("x-telegram-bot-api-secret-token", "")
        return bool(supplied and hmac.compare_digest(supplied, expected))

    def list_conversations(self) -> list[dict[str, Any]]:
        return self._sandbox.list_conversations()

    def read_messages(self, conversation_id: str, *, limit: int = 30) -> list[dict[str, Any]]:
        return self._sandbox.read_messages(conversation_id, limit=limit)

    def search_messages(self, query: str) -> list[dict[str, Any]]:
        return self._sandbox.search_messages(query)

    def send_message(
        self,
        *,
        conversation_id: str,
        text: str,
        idempotency_key: str,
        scheduled_for: str | None = None,
    ) -> dict[str, Any]:
        self._require_bot_token()
        if scheduled_for:
            raise ValueError("Telegram Bot API does not natively schedule future sends; use Daily Assistant reminder.")
        cleaned_text = text.strip()
        if not cleaned_text:
            raise ValueError("Telegram message text cannot be empty")
        if len(cleaned_text) > 4096:
            raise ValueError("Telegram message text exceeds 4096 character limit")
        chat_id = self._validate_chat_id(conversation_id)
        norm_conv_id = conversation_id if conversation_id.startswith("tg-chat-") else f"tg-chat-{chat_id}"

        with self._store.lock:
            existing = self._store.connection.execute(
                "SELECT * FROM messaging_messages WHERE idempotency_key = ? AND status = 'sent'",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return {"sent": True, "idempotent": True, "provider": "telegram", "message": dict(existing)}

        try:
            resp = self._client.post("/sendMessage", json={"chat_id": chat_id, "text": cleaned_text})
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            # Telegram Bot API lacks server-side idempotency keys; surface uncertain timeout cleanly
            raise MessagingTransientError(
                f"Telegram transport error (delivery state uncertain; Bot API lacks native idempotency): {self._scrub(str(exc))}"
            ) from exc

        if resp.status_code == 401:
            raise ConnectorAuthenticationError("Telegram bot token unauthorized or revoked (HTTP 401)")
        if resp.status_code == 403:
            raise ConnectorPermissionError(
                f"Telegram bot does not have permission to send to chat '{chat_id}' (HTTP 403)"
            )
        if resp.status_code == 404:
            raise ConnectorNotFoundError("Telegram endpoint or chat not found (HTTP 404)")
        if resp.status_code == 429:
            ra = parse_retry_after(resp)
            raise MessagingRateLimitError(
                retry_after_seconds=ra,
                message=f"Telegram rate limit exceeded (retry_after={ra}s)",
            )
        if resp.status_code >= 500:
            raise MessagingTransientError(f"Telegram server error HTTP {resp.status_code}")
        if resp.status_code >= 400:
            desc = ""
            try:
                err_obj = resp.json()
                if isinstance(err_obj, dict):
                    desc = str(err_obj.get("description") or "")
            except Exception:
                desc = ""
            raise ConnectorResponseError(
                f"Telegram API rejected request (HTTP {resp.status_code})"
                + (f": {self._scrub(desc)}" if desc else "")
            )

        data = parse_json_object(resp, provider="Telegram")
        if data.get("ok") is not True or not isinstance(data.get("result"), dict):
            raise ConnectorResponseError(
                f"Telegram returned malformed or non-ok payload: {self._scrub(str(data.get('description') or ''))}"
            )
        result = data["result"]
        ext_msg_id = result.get("message_id")
        if ext_msg_id is None:
            raise ConnectorResponseError("Telegram sendMessage response missing result.message_id")

        now = utc_now_iso()
        mid = f"tmsg-{uuid4().hex[:12]}"
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO messaging_conversations (
                    conversation_id, provider, external_chat_id, title, last_message_at, metadata_json
                ) VALUES (?, 'telegram', ?, ?, ?, '{}')
                ON CONFLICT(conversation_id) DO UPDATE SET last_message_at = excluded.last_message_at
                """,
                (norm_conv_id, chat_id, f"Telegram {chat_id}", now),
            )
            self._store.connection.execute(
                """
                INSERT OR IGNORE INTO messaging_messages (
                    id, conversation_id, provider, direction, sender, body_text,
                    status, external_message_id, idempotency_key, scheduled_for, created_at
                ) VALUES (?, ?, 'telegram', 'outbound', 'assistant', ?, 'sent', ?, ?, NULL, ?)
                """,
                (mid, norm_conv_id, cleaned_text, str(ext_msg_id), idempotency_key, now),
            )
        return {
            "sent": True,
            "provider": "telegram",
            "idempotent": False,
            "external_message_id": str(ext_msg_id),
            "receipt": data,
        }


class WhatsAppBusinessProvider(MessagingProvider):
    """Official Meta WhatsApp Business Cloud API interface (disabled until business credentials exist)."""

    provider_name = "whatsapp_business"

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def status(self) -> dict[str, Any]:
        configured = bool(
            self._settings.whatsapp_access_token and self._settings.whatsapp_phone_number_id
        )
        return {
            "provider": "whatsapp_business",
            "mode": "cloud_api",
            "configured": configured,
            "connected": False,
            "authenticated": configured,
            "note": (
                "Business Cloud API configured"
                if configured
                else "Not connected (requires official WhatsApp Business Cloud token & phone number ID)."
            ),
        }

    def verify_webhook(self, *, headers: dict[str, str]) -> bool:
        return False

    def list_conversations(self) -> list[dict[str, Any]]:
        return []

    def read_messages(self, conversation_id: str, *, limit: int = 30) -> list[dict[str, Any]]:
        return []

    def search_messages(self, query: str) -> list[dict[str, Any]]:
        return []

    def send_message(
        self,
        *,
        conversation_id: str,
        text: str,
        idempotency_key: str,
        scheduled_for: str | None = None,
    ) -> dict[str, Any]:
        if not (self._settings.whatsapp_access_token and self._settings.whatsapp_phone_number_id):
            raise RuntimeError("WhatsApp Business Cloud API credentials are not configured")
        raise RuntimeError("Template approval and Graph HTTP submission required for live WhatsApp Business")

"""Telegram Mobile Command Centre, command router, notifications, and polling lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from threading import Event, RLock
from typing import Any

import httpx

from personal_ai.config.settings import Settings
from personal_ai.core.audit.manager import AuditManager
from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso
from personal_ai.integrations.daily.scheduler import DailyAssistantStore
from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorPermissionError,
    scrub_secret_text,
)
from personal_ai.integrations.llm.providers import is_greeting_text
from personal_ai.integrations.messaging.providers import (
    MessagingRateLimitError,
    MessagingTransientError,
)
from personal_ai.integrations.messaging.scheduled import ScheduledMessagingService
from personal_ai.integrations.telegram.approvals import TelegramTwoStepApprovalCoordinator
from personal_ai.integrations.telegram.bot_api import TelegramBotApiClient
from personal_ai.schemas.tasks import (
    ApprovalRequest,
    ApprovalStatus,
    StepStatus,
    TaskRecord,
    TaskStatus,
)

logger = logging.getLogger(__name__)

_AGENT_ALIASES: dict[str, str] = {
    "computer": "computer-agent",
    "computer-agent": "computer-agent",
    "pc": "computer-agent",
    "email": "email-agent",
    "email-agent": "email-agent",
    "mail": "email-agent",
    "messaging": "messaging-agent",
    "messaging-agent": "messaging-agent",
    "msg": "messaging-agent",
    "daily": "daily-agent",
    "daily-agent": "daily-agent",
    "assistant": "daily-agent",
    "knowledge": "knowledge-agent",
    "knowledge-agent": "knowledge-agent",
    "kb": "knowledge-agent",
    "voice": "voice-agent",
    "voice-agent": "voice-agent",
    "call": "voice-agent",
}

_BOT_COMMANDS_SPEC: list[dict[str, str]] = [
    {"command": "start", "description": "Initialize and verify authorized operator session"},
    {"command": "help", "description": "Show supported commands and examples"},
    {"command": "status", "description": "Personal AI, SentinelAgent, and worker status"},
    {"command": "agents", "description": "Show all 6 agents and availability"},
    {"command": "agent", "description": "Select or talk to an individual agent"},
    {"command": "ask", "description": "Submit a natural-language task"},
    {"command": "tasks", "description": "List recent tasks and statuses"},
    {"command": "task", "description": "Inspect task details (/task <id>)"},
    {"command": "cancel", "description": "Cancel a task (/cancel <id>)"},
    {"command": "schedule", "description": "View schedules or add a reminder"},
    {"command": "approvals", "description": "List pending actions needing 2-step approval"},
    {"command": "approve", "description": "Begin 2-step approval review (/approve <id>)"},
    {"command": "reject", "description": "Reject pending approval (/reject <id>)"},
    {"command": "health", "description": "Detailed operational and security health"},
]

_SEVERITY_RANK = {"info": 1, "important": 2, "critical": 3}
_NOTIFY_THRESHOLD = {"all": 1, "important": 2, "critical": 3}

_NEGATED_ACTION_PHRASE_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|without|never)\b[^.;\n]*?"
    r"\b(?:retry|re-try|rerun|re-run|resume|fix|repair|restart|execute|run|modify|edit|update|change|delete|remove|cancel)\b"
    r"(?:[^.;\n]*)",
    re.IGNORECASE,
)
_POSITIVE_MUTATION_VERB_RE = re.compile(
    r"\b(?:retry|re-try|rerun|re-run|resume|fix|repair|restart|execute|run\s+again|delete|remove|drop|clear|purge|modify|edit|update|cancel|approve|reject|create|schedule)\b",
    re.IGNORECASE,
)
_EXPLICIT_TASK_ID_RE = re.compile(r"\b(task-[a-f0-9]{6,24})\b", re.IGNORECASE)
_TASK_COUNT_WORDS: dict[str, int] = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
}
_LAST_FAIL_RE = re.compile(
    r"\b(?:why|explain|reason|error|what\s+happened|diagnose)\b.*\b(?:last|latest|recent|previous)\b.*\b(?:task|failure|failed)\b"
    r"|\b(?:last|latest|recent|previous)\s+(?:failed\s+)?task\b.*\b(?:fail|failed|error|why)\b",
    re.IGNORECASE,
)
_HISTORY_QUERY_RE = re.compile(
    r"\b(?:tasks?|failures?)\b",
    re.IGNORECASE,
)
_HISTORY_CUE_RE = re.compile(
    r"\b(?:show|list|view|get|display|inspect|explain|what|which|details|summary|history|recent|last|latest|failed|completed|pending)\b",
    re.IGNORECASE,
)
_NON_DIAGNOSTIC_DOMAIN_RE = re.compile(
    r"\b(?:daily\s+task|todo|to-do|remind|calendar|email|inbox|knowledge|note|voice)\b",
    re.IGNORECASE,
)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


class TelegramMobileCommandCentre:
    """Single authorized Telegram Bot interface controlling the entire Personal AI ecosystem."""

    BOT_NAME = "mobile_command_centre"

    def __init__(
        self,
        *,
        settings: Settings,
        store: SQLiteStore,
        audit: AuditManager,
        daily_store: DailyAssistantStore,
        scheduled_messaging: ScheduledMessagingService,
        approval_coordinator: TelegramTwoStepApprovalCoordinator,
        submit_command_fn: Callable[[str], TaskRecord],
        approve_fn: Callable[[str, bool, str, str], tuple[ApprovalRequest, TaskRecord | None]],
        cancel_fn: Callable[[str, str], TaskRecord],
        get_task_fn: Callable[[str], TaskRecord | None],
        list_tasks_fn: Callable[[int], list[TaskRecord]],
        list_tasks_filtered_fn: Callable[[int, str | None], list[TaskRecord]] | None = None,
        dashboard_state_fn: Callable[[], dict[str, Any]],
        operational_health_fn: Callable[[], dict[str, Any]],
        trigger_incoming_call_fn: Callable[[str, str | None, float | None], dict[str, Any]] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._audit = audit
        self._daily = daily_store
        self._scheduled_messaging = scheduled_messaging
        self.approvals = approval_coordinator
        self._submit_command = submit_command_fn
        self._approve = approve_fn
        self._cancel_task = cancel_fn
        self._get_task = get_task_fn
        self._list_tasks = list_tasks_fn
        self._list_tasks_filtered = list_tasks_filtered_fn
        self._dashboard_state = dashboard_state_fn
        self._operational_health = operational_health_fn
        self._trigger_incoming_call = trigger_incoming_call_fn

        self.api = TelegramBotApiClient(
            bot_token=settings.telegram_bot_token,
            webhook_secret=settings.telegram_webhook_secret,
            request_timeout_sec=max(10.0, float(settings.telegram_poll_timeout_sec) + 10.0),
            transport=transport,
            extra_secrets=settings.secret_values(),
        )
        self._lock = RLock()
        self._rate_buckets: dict[int, deque[float]] = {}
        self._last_sentinel_healthy: bool | None = None
        self._last_worker_status: str | None = None
        self._init_bot_state()

    def close(self) -> None:
        self.api.close()

    @property
    def enabled(self) -> bool:
        return bool(self._settings.telegram_enabled)

    def configuration_error(self) -> str | None:
        if not self._settings.telegram_enabled:
            return None
        if not (self._settings.telegram_bot_token or "").strip():
            return "TELEGRAM_ENABLED=true but TELEGRAM_BOT_TOKEN is missing."
        if not self.api.has_valid_token_format:
            return "Configured TELEGRAM_BOT_TOKEN format is invalid."
        if not self._settings.telegram_allowed_user_ids:
            return "TELEGRAM_ENABLED=true requires numeric TELEGRAM_ALLOWED_USER_IDS."
        return None

    @property
    def is_configured(self) -> bool:
        return self.enabled and self.configuration_error() is None

    def _init_bot_state(self) -> None:
        cfg_err = self.configuration_error()
        init_status = (
            "disabled"
            if not self.enabled
            else ("misconfigured" if cfg_err else "stopped")
        )
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO telegram_bot_state (
                    bot_name, status, polling_enabled, last_error, last_error_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(bot_name) DO UPDATE SET
                    status = excluded.status,
                    polling_enabled = excluded.polling_enabled,
                    last_error = excluded.last_error,
                    last_error_at = excluded.last_error_at,
                    updated_at = excluded.updated_at
                """,
                (
                    self.BOT_NAME,
                    init_status,
                    1 if (self.enabled and self._settings.telegram_polling_enabled) else 0,
                    cfg_err,
                    now if cfg_err else None,
                    now,
                ),
            )

    def _update_bot_state(self, **fields: Any) -> None:
        now = utc_now_iso()
        assignments: list[str] = ["updated_at = ?"]
        params: list[Any] = [now]
        for key, val in fields.items():
            if key in {
                "bot_username",
                "status",
                "polling_enabled",
                "last_update_id",
                "last_poll_at",
                "last_success_at",
                "last_error",
                "last_error_at",
            }:
                assignments.append(f"{key} = ?")
                params.append(val)
            elif key in {
                "updates_processed_delta",
                "unauthorized_attempts_delta",
                "notifications_sent_delta",
                "notifications_failed_delta",
            }:
                col = key.replace("_delta", "_total")
                assignments.append(f"{col} = {col} + ?")
                params.append(int(val))
        params.append(self.BOT_NAME)
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                f"UPDATE telegram_bot_state SET {', '.join(assignments)} WHERE bot_name = ?",
                params,
            )

    def get_last_offset(self) -> int:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT last_update_id FROM telegram_bot_state WHERE bot_name = ?",
                (self.BOT_NAME,),
            ).fetchone()
        last_id = int(row["last_update_id"]) if row and row["last_update_id"] else 0
        return (last_id + 1) if last_id > 0 else 0

    def _scrub(self, text: str) -> str:
        return scrub_secret_text(text, self._settings.secret_values())

    def _extract_sender_and_chat(
        self, update: dict[str, Any]
    ) -> tuple[str, dict[str, Any], int | None, int | None, str]:
        if isinstance(update.get("callback_query"), dict):
            cq = update["callback_query"]
            frm = cq.get("from") if isinstance(cq.get("from"), dict) else {}
            msg = cq.get("message") if isinstance(cq.get("message"), dict) else {}
            chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
            uid = frm.get("id")
            cid = chat.get("id")
            return (
                "callback_query",
                cq,
                uid if isinstance(uid, int) and not isinstance(uid, bool) else None,
                cid if isinstance(cid, int) and not isinstance(cid, bool) else None,
                str(chat.get("type") or ""),
            )
        if isinstance(update.get("message"), dict):
            msg = update["message"]
            frm = msg.get("from") if isinstance(msg.get("from"), dict) else {}
            chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
            uid = frm.get("id")
            cid = chat.get("id")
            return (
                "message",
                msg,
                uid if isinstance(uid, int) and not isinstance(uid, bool) else None,
                cid if isinstance(cid, int) and not isinstance(cid, bool) else None,
                str(chat.get("type") or ""),
            )
        return "unsupported", {}, None, None, ""

    def _is_authorized(self, user_id: int | None, chat_id: int | None, chat_type: str) -> tuple[bool, str]:
        if not self._settings.telegram_allowed_user_ids:
            return False, "allowlist_not_configured"
        if user_id is None or chat_id is None:
            return False, "missing_numeric_identity"
        if chat_type != "private":
            return False, f"non_private_chat:{chat_type or 'unknown'}"
        if user_id not in self._settings.telegram_allowed_user_ids:
            return False, "user_not_allowlisted"
        allowed_chats = self._settings.telegram_allowed_chat_ids
        if allowed_chats:
            if chat_id not in allowed_chats:
                return False, "chat_not_allowlisted"
        elif chat_id != user_id:
            return False, "private_chat_user_mismatch"
        return True, "authorized"

    def _check_rate_limit(self, user_id: int) -> bool:
        now = time.monotonic()
        window = self._settings.telegram_rate_limit_window_sec
        limit = self._settings.telegram_rate_limit_max_commands
        with self._lock:
            q = self._rate_buckets.setdefault(user_id, deque())
            while q and (now - q[0]) > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def _claim_update_id(
        self,
        *,
        update_id: int,
        user_id: int | None,
        chat_id: int | None,
        update_type: str,
        summary: str | None,
        status: str,
    ) -> bool:
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            try:
                self._store.connection.execute("BEGIN IMMEDIATE")
                self._store.connection.execute(
                    """
                    INSERT INTO telegram_processed_updates (
                        update_id, user_id, chat_id, update_type, command_summary, status, processed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        update_id,
                        user_id,
                        chat_id,
                        update_type,
                        (summary or "")[:160],
                        status,
                        now,
                    ),
                )
            except sqlite3.IntegrityError:
                self._store.connection.rollback()
                return False
        return True

    def _finalize_update_record(self, update_id: int, status: str) -> None:
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                "UPDATE telegram_processed_updates SET status = ? WHERE update_id = ?",
                (status, update_id),
            )
            self._store.connection.execute(
                """
                UPDATE telegram_bot_state
                SET last_update_id = MAX(last_update_id, ?),
                    updates_processed_total = updates_processed_total + 1,
                    last_success_at = ?,
                    updated_at = ?
                WHERE bot_name = ?
                """,
                (update_id, utc_now_iso(), utc_now_iso(), self.BOT_NAME),
            )

    def _get_user_session(self, user_id: int) -> dict[str, Any]:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM telegram_user_sessions WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        return dict(row) if row else {"user_id": user_id, "selected_agent_id": None, "last_task_id": None}

    def _upsert_user_session(
        self,
        user_id: int,
        *,
        selected_agent_id: str | None | object = ...,
        last_task_id: str | None | object = ...,
    ) -> None:
        now = utc_now_iso()
        current = self._get_user_session(user_id)
        sel = current.get("selected_agent_id") if selected_agent_id is ... else selected_agent_id
        ltask = current.get("last_task_id") if last_task_id is ... else last_task_id
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO telegram_user_sessions (
                    user_id, selected_agent_id, last_task_id, last_command_at, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    selected_agent_id = excluded.selected_agent_id,
                    last_task_id = excluded.last_task_id,
                    last_command_at = excluded.last_command_at,
                    updated_at = excluded.updated_at
                """,
                (user_id, sel, ltask, now, now),
            )

    def _safe_send(
        self,
        *,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        try:
            return self.api.send_message(chat_id=chat_id, text=text, reply_markup=reply_markup)
        except Exception as exc:
            logger.warning(
                "Telegram reply delivery deferred/failed",
                extra={"chat_id": chat_id, "error": self._scrub(str(exc))},
            )
            return []

    def process_update(self, update: dict[str, Any]) -> dict[str, Any]:
        """Process one Telegram Bot API update securely, idempotently, and fail-closed."""
        if not isinstance(update, dict):
            return {"ignored": True, "reason": "malformed_non_dict_update"}
        raw_uid = update.get("update_id")
        if not isinstance(raw_uid, int) or isinstance(raw_uid, bool):
            return {"ignored": True, "reason": "missing_or_invalid_update_id"}
        update_id = int(raw_uid)

        if self.configuration_error() is not None:
            return {"ignored": True, "update_id": update_id, "reason": "misconfigured"}

        upd_type, payload, user_id, chat_id, chat_type = self._extract_sender_and_chat(update)
        raw_summary = (
            str(payload.get("data") or "")
            if upd_type == "callback_query"
            else str(payload.get("text") or "")
        )
        claimed = self._claim_update_id(
            update_id=update_id,
            user_id=user_id,
            chat_id=chat_id,
            update_type=upd_type,
            summary=raw_summary,
            status="processing",
        )
        if not claimed:
            return {"duplicate": True, "update_id": update_id}

        if upd_type == "unsupported":
            self._finalize_update_record(update_id, "ignored_unsupported")
            return {"ignored": True, "update_id": update_id, "reason": "unsupported_update_type"}

        auth_ok, auth_reason = self._is_authorized(user_id, chat_id, chat_type)
        if not auth_ok:
            self._update_bot_state(
                last_update_id=update_id,
                unauthorized_attempts_delta=1,
            )
            self._finalize_update_record(update_id, "rejected_auth")
            self._audit.record(
                trace_id=f"tg-auth-{update_id}",
                actor_id=f"telegram:{user_id if user_id is not None else 'unknown'}",
                event_type="TELEGRAM_UNAUTHORIZED_ACCESS",
                decision="DENY",
                details={
                    "update_id": update_id,
                    "chat_type": chat_type,
                    "reason": auth_reason,
                },
            )
            if upd_type == "callback_query" and payload.get("id"):
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(
                        callback_query_id=str(payload["id"]),
                        text="Unauthorized.",
                        show_alert=True,
                    )
            elif chat_type == "private" and chat_id is not None:
                self._safe_send(chat_id=chat_id, text="Unauthorized access denied.")
            return {"authorized": False, "update_id": update_id, "reason": auth_reason}

        assert user_id is not None and chat_id is not None
        if not self._check_rate_limit(user_id):
            self._finalize_update_record(update_id, "rate_limited")
            if upd_type == "callback_query" and payload.get("id"):
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(
                        callback_query_id=str(payload["id"]),
                        text="Rate limit exceeded. Please wait a moment.",
                        show_alert=True,
                    )
            else:
                self._safe_send(chat_id=chat_id, text="Rate limit exceeded. Please wait briefly.")
            return {"authorized": True, "rate_limited": True, "update_id": update_id}

        try:
            if upd_type == "callback_query":
                result = self._handle_callback_query(
                    payload,
                    user_id=user_id,
                    chat_id=chat_id,
                    update_id=update_id,
                )
            else:
                result = self._handle_message(
                    payload,
                    user_id=user_id,
                    chat_id=chat_id,
                    update_id=update_id,
                )
            self._finalize_update_record(update_id, "completed")
            return {"authorized": True, "update_id": update_id, **result}
        except Exception as exc:
            err_msg = self._scrub(f"{type(exc).__name__}: {exc}")
            self._finalize_update_record(update_id, "failed")
            self._audit.record(
                trace_id=f"tg-upd-{update_id}",
                actor_id=f"operator:telegram:{user_id}",
                event_type="TELEGRAM_UPDATE_ERROR",
                decision="ERROR",
                details={"update_id": update_id, "error": err_msg[:300]},
            )
            self._safe_send(
                chat_id=chat_id,
                text=f"Error processing Telegram command: {err_msg[:300]}",
            )
            return {"authorized": True, "update_id": update_id, "error": err_msg}

    def _handle_message(
        self,
        msg: dict[str, Any],
        *,
        user_id: int,
        chat_id: int,
        update_id: int,
    ) -> dict[str, Any]:
        text = str(msg.get("text") or "").strip()
        if not text:
            self._safe_send(
                chat_id=chat_id,
                text="Send a text command or natural-language instruction. Type /help for options.",
            )
            return {"handled": "empty_text"}

        self._upsert_user_session(user_id)

        if text.startswith("/"):
            return self._handle_slash_command(
                text, user_id=user_id, chat_id=chat_id, update_id=update_id
            )

        lower = text.lower()
        if any(
            phrase in lower
            for phrase in (
                "status report of all six agents",
                "status of all six agents",
                "status of all agents",
            )
        ):
            self._cmd_agents(chat_id=chat_id)
            return {"handled": "nl_agent_status_report"}

        if is_greeting_text(text):
            return self._handle_greeting(chat_id=chat_id)

        diag_result = self._try_handle_task_history_nl(text, chat_id=chat_id)
        if diag_result is not None:
            return diag_result

        return self._run_nl_task(text, user_id=user_id, chat_id=chat_id)

    def _handle_slash_command(
        self,
        raw_text: str,
        *,
        user_id: int,
        chat_id: int,
        update_id: int,
    ) -> dict[str, Any]:
        parts = raw_text.split(None, 1)
        cmd = parts[0].split("@", 1)[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "/start":
            self._audit.record(
                trace_id=f"tg-start-{update_id}",
                actor_id=f"operator:telegram:{user_id}",
                event_type="TELEGRAM_OPERATOR_SESSION_VERIFIED",
                decision="ALLOW",
                details={"user_id": user_id, "chat_id": chat_id},
            )
            welcome = (
                "Sentinel Personal AI — Mobile Command Centre\n"
                f"Verified Operator ID: {user_id}\n\n"
                "All 6 specialized agents are accessible from this bot:\n"
                "1. Computer Agent\n2. Email Agent\n3. Messaging Agent\n"
                "4. Daily Assistant\n5. Knowledge Agent\n6. Voice & Call Agent\n\n"
                "Sensitive operations require Two-Step Human Approval, Ed25519 signing, "
                "and SentinelAgent authorization.\nSend any natural-language message or use /help."
            )
            markup = {
                "inline_keyboard": [
                    [
                        {"text": "Status", "callback_data": "tg:cmd:status"},
                        {"text": "Agents", "callback_data": "tg:cmd:agents"},
                        {"text": "Approvals", "callback_data": "tg:cmd:approvals"},
                    ],
                    [
                        {"text": "Tasks", "callback_data": "tg:cmd:tasks"},
                        {"text": "Schedule", "callback_data": "tg:cmd:schedule"},
                        {"text": "Health", "callback_data": "tg:cmd:health"},
                    ],
                ]
            }
            self._safe_send(chat_id=chat_id, text=welcome, reply_markup=markup)
            return {"command": "/start"}

        if cmd == "/help":
            help_text = (
                "Telegram Mobile Command Centre Commands:\n\n"
                "/start — Verify operator session & quick controls\n"
                "/help — Show commands and examples\n"
                "/status — Overall Personal AI & SentinelAgent status\n"
                "/agents — Status & availability of all 6 agents\n"
                "/agent [name|clear] [task] — Select agent or run agent command\n"
                "/ask <instruction> — Submit natural-language command\n"
                "/tasks [status] [limit] — List recent tasks (all|completed|failed|pending)\n"
                "/task <task_id> — Detailed step-by-step task info\n"
                "/cancel <task_id> — Cancel a task\n"
                "/schedule [briefing|remind <when> | <title>] — View or add reminders\n"
                "/approvals — Show pending 2-step approvals\n"
                "/approve <approval_id> — Begin 2-step confirmation review\n"
                "/reject <approval_id> [reason] — Reject pending action\n"
                "/health — Full operational health report\n\n"
                "Examples:\n"
                "- Summarize my latest research notes.\n"
                "- Ask the Knowledge Agent to search my project documents.\n"
                "- Send an email to Rahul about the project update."
            )
            self._safe_send(chat_id=chat_id, text=help_text)
            return {"command": "/help"}

        if cmd == "/status":
            self._cmd_status(user_id=user_id, chat_id=chat_id)
            return {"command": "/status"}

        if cmd == "/agents":
            self._cmd_agents(chat_id=chat_id)
            return {"command": "/agents"}

        if cmd == "/agent":
            return self._cmd_agent(arg, user_id=user_id, chat_id=chat_id)

        if cmd == "/ask":
            if not arg:
                self._safe_send(chat_id=chat_id, text="Usage: /ask <natural-language command>")
                return {"command": "/ask", "missing_arg": True}
            return self._run_nl_task(arg, user_id=user_id, chat_id=chat_id)

        if cmd == "/tasks":
            self._cmd_tasks(arg, chat_id=chat_id)
            return {"command": "/tasks"}

        if cmd == "/task":
            self._cmd_task_detail(arg, chat_id=chat_id)
            return {"command": "/task"}

        if cmd == "/cancel":
            if not arg:
                self._safe_send(chat_id=chat_id, text="Usage: /cancel <task_id>")
                return {"command": "/cancel", "missing_arg": True}
            try:
                task = self._cancel_task(arg.split()[0], f"operator:telegram:{user_id}")
                self._safe_send(
                    chat_id=chat_id,
                    text=f"Task {task.id} cancelled (status={task.status.value}, trace={task.trace_id}).",
                )
            except KeyError as exc:
                self._safe_send(chat_id=chat_id, text=str(exc))
            return {"command": "/cancel"}

        if cmd == "/schedule":
            self._cmd_schedule(arg, chat_id=chat_id)
            return {"command": "/schedule"}

        if cmd == "/approvals":
            self._cmd_approvals(user_id=user_id, chat_id=chat_id)
            return {"command": "/approvals"}

        if cmd == "/approve":
            if not arg:
                self._safe_send(chat_id=chat_id, text="Usage: /approve <approval_id>")
                return {"command": "/approve", "missing_arg": True}
            apr_id = arg.split()[0]
            res = self.approvals.begin_stage1_by_approval_id(
                apr_id,
                telegram_user_id=user_id,
                telegram_chat_id=chat_id,
                update_id=update_id,
            )
            if not res.get("ok"):
                self._safe_send(chat_id=chat_id, text=str(res.get("error") or "Approval failed."))
            else:
                sent = self._safe_send(
                    chat_id=chat_id,
                    text=res["message_text"],
                    reply_markup=res["reply_markup"],
                )
                if sent and sent[0].get("message_id"):
                    self.approvals.attach_message_id(res["session"]["id"], int(sent[0]["message_id"]))
            return {"command": "/approve", "approval_id": apr_id}

        if cmd == "/reject":
            if not arg:
                self._safe_send(chat_id=chat_id, text="Usage: /reject <approval_id> [reason]")
                return {"command": "/reject", "missing_arg": True}
            tokens = arg.split(None, 1)
            apr_id = tokens[0]
            reason = tokens[1] if len(tokens) > 1 else "Rejected via Telegram /reject"
            try:
                decided, task = self._approve(
                    apr_id, False, f"operator:telegram:{user_id}", reason
                )
                self._safe_send(
                    chat_id=chat_id,
                    text=(
                        f"Approval {decided.id} rejected.\n"
                        f"Task {decided.task_id}: {task.status.value if task else 'rejected'}"
                    ),
                )
            except KeyError as exc:
                self._safe_send(chat_id=chat_id, text=str(exc))
            return {"command": "/reject", "approval_id": apr_id}

        if cmd == "/health":
            self._cmd_health(chat_id=chat_id)
            return {"command": "/health"}

        self._safe_send(
            chat_id=chat_id,
            text=f"Unknown command '{cmd}'. Type /help for supported commands.",
        )
        return {"command": cmd, "unknown": True}

    def _cmd_status(self, *, user_id: int, chat_id: int) -> None:
        state = self._dashboard_state()
        health = self._operational_health()
        sent = state["integrations"]["sentinelagent"]
        tasks = state.get("tasks") or []
        pending_aprs = state.get("pending_approvals") or []
        worker = state["integrations"]["scheduler_worker"]
        sess = self._get_user_session(user_id)
        pinned = sess.get("selected_agent_id") or "auto (Command Centre)"
        counts: dict[str, int] = {}
        for t in tasks:
            st = str(t.get("status") or "unknown")
            counts[st] = counts.get(st, 0) + 1
        active_agents = sum(1 for a in (state.get("agents") or []) if a.get("availability") == "available")
        text = (
            f"Personal AI Status: {str(health.get('status') or 'unknown').upper()}\n"
            f"SentinelAgent ({sent.get('mode')}): "
            f"{'HEALTHY' if sent.get('health', {}).get('healthy') else 'UNAVAILABLE'}\n"
            f"Background Worker: {worker.get('status')}\n"
            f"Agents Ready: {active_agents} / {len(state.get('agents') or [])}\n"
            f"Pinned Agent: {pinned}\n"
            f"Pending Approvals: {len(pending_aprs)}\n"
            f"Recent Tasks: {json.dumps(counts)}"
        )
        self._safe_send(chat_id=chat_id, text=text)

    def _cmd_agents(self, *, chat_id: int) -> None:
        state = self._dashboard_state()
        agents = state.get("agents") or []
        lines = ["Specialized Agents Status:"]
        keyboard_rows: list[list[dict[str, str]]] = []
        row_buf: list[dict[str, str]] = []
        for a in agents:
            lid = str(a["logical_id"])
            lines.append(
                f"- {a['display_name']} ({lid}): status={a['status']} "
                f"| availability={a.get('availability', 'unknown')} "
                f"| {a.get('health_detail', '')}"
            )
            row_buf.append({"text": lid.replace("-agent", "").title(), "callback_data": f"tg:agt:{lid}"})
            if len(row_buf) == 3:
                keyboard_rows.append(row_buf)
                row_buf = []
        if row_buf:
            keyboard_rows.append(row_buf)
        keyboard_rows.append([{"text": "Clear Agent Selection", "callback_data": "tg:agt:clear"}])
        self._safe_send(
            chat_id=chat_id,
            text="\n".join(lines),
            reply_markup={"inline_keyboard": keyboard_rows},
        )

    def _cmd_agent(self, arg: str, *, user_id: int, chat_id: int) -> dict[str, Any]:
        if not arg:
            sess = self._get_user_session(user_id)
            cur = sess.get("selected_agent_id") or "auto (Command Centre)"
            self._safe_send(
                chat_id=chat_id,
                text=(
                    f"Active agent mode: {cur}\n"
                    "Use /agent <name> [instruction] or /agent clear.\n"
                    "Names: computer, email, messaging, daily, knowledge, voice."
                ),
            )
            self._cmd_agents(chat_id=chat_id)
            return {"command": "/agent", "mode": "picker"}

        tokens = arg.split(None, 1)
        alias = tokens[0].lower()
        rest = tokens[1].strip() if len(tokens) > 1 else ""
        if alias in {"clear", "auto", "none", "reset"}:
            self._upsert_user_session(user_id, selected_agent_id=None)
            self._safe_send(chat_id=chat_id, text="Cleared agent pin. Command Centre auto-routing restored.")
            return {"command": "/agent", "selected": None}

        resolved = _AGENT_ALIASES.get(alias)
        if not resolved:
            self._safe_send(
                chat_id=chat_id,
                text=f"Unknown agent '{tokens[0]}'. Valid: computer, email, messaging, daily, knowledge, voice.",
            )
            return {"command": "/agent", "unknown_agent": tokens[0]}

        self._upsert_user_session(user_id, selected_agent_id=resolved)
        if not rest:
            self._safe_send(
                chat_id=chat_id,
                text=f"Selected {resolved}. Subsequent messages target {resolved} until /agent clear.",
            )
            return {"command": "/agent", "selected": resolved}

        prompt = f"Ask the {resolved.replace('-agent', '').title()} Agent: {rest}"
        return self._run_nl_task(prompt, user_id=user_id, chat_id=chat_id, forced_agent_id=resolved)

    def _fetch_tasks(self, *, limit: int = 8, status: str | None = None) -> list[TaskRecord]:
        safe_limit = max(1, min(int(limit), 25))
        if self._list_tasks_filtered is not None:
            return self._list_tasks_filtered(safe_limit, status)
        tasks = self._list_tasks(max(safe_limit, 50))
        if status and status.lower() != "all":
            flt = status.strip().lower()
            if flt == "pending":
                pending_states = {"planned", "awaiting_approval", "approved", "running"}
                tasks = [t for t in tasks if t.status.value in pending_states]
            else:
                try:
                    target_status = TaskStatus(flt).value
                except ValueError as exc:
                    raise ValueError(f"Unsupported task status filter '{status}'") from exc
                tasks = [t for t in tasks if t.status.value == target_status]
        return tasks[:safe_limit]

    def _handle_greeting(self, *, chat_id: int) -> dict[str, Any]:
        health = self._operational_health()
        comps = health.get("components") or {}
        sa_info = comps.get("sentinelagent") or {}
        sa_label = "HEALTHY" if sa_info.get("state") == "healthy" or sa_info.get("healthy") else "UNAVAILABLE"
        reply = (
            "Hello! I am Sentinel Personal AI — Mobile Command Centre.\n"
            f"System Health: {str(health.get('status') or 'unknown').upper()} | "
            f"SentinelAgent ({sa_info.get('mode', '-') }): {sa_label}\n\n"
            "Send a specific instruction for one of the 6 agents, or use:\n"
            "/status — System & task counts\n"
            "/tasks failed — Inspect recent failures\n"
            "/agents — View available agents\n"
            "/help — Command guide"
        )
        self._safe_send(chat_id=chat_id, text=reply)
        return {"handled": "greeting", "read_only": True}

    @staticmethod
    def _extract_requested_count(text: str, *, default: int = 5) -> int:
        digit_match = re.search(r"\b(\d{1,2})\b", text)
        if digit_match:
            return max(1, min(int(digit_match.group(1)), 20))
        lower = text.lower()
        for word, val in _TASK_COUNT_WORDS.items():
            if re.search(rf"\b{word}\b", lower):
                return val
        return default

    def _format_task_history_lines(
        self,
        tasks: list[TaskRecord],
        *,
        heading: str,
        include_steps: bool = True,
    ) -> tuple[str, list[list[dict[str, str]]]]:
        lines = [heading]
        buttons: list[list[dict[str, str]]] = []
        for t in tasks:
            cmd_preview = self._scrub(t.command_text).replace("\n", " ")[:90]
            lines.append(
                f"\n- {t.id} [{t.status.value.upper()}] agent={t.selected_agent_id}"
            )
            lines.append(f"  Created: {t.created_at} | Trace: {t.trace_id}")
            lines.append(f"  Command: {cmd_preview}")
            if t.error_message:
                lines.append(f"  Error: {self._scrub(t.error_message)[:240]}")
            elif t.summary:
                lines.append(f"  Summary: {self._scrub(t.summary)[:180]}")
            if include_steps and t.steps:
                for st in t.steps[:4]:
                    st_line = (
                        f"  Step {st.step_index + 1} ({st.id}): "
                        f"{st.agent_id}/{st.tool_name} -> {st.status.value}"
                    )
                    if st.error_message:
                        st_line += f" | Error: {self._scrub(st.error_message)[:140]}"
                    lines.append(st_line)
                if len(t.steps) > 4:
                    lines.append(f"  ... +{len(t.steps) - 4} more step(s)")
            row = [{"text": f"Inspect {t.id[-6:]}", "callback_data": f"tg:tsk:{t.id}"}]
            if t.status in {TaskStatus.PLANNED, TaskStatus.AWAITING_APPROVAL, TaskStatus.RUNNING}:
                row.append({"text": f"Cancel {t.id[-6:]}", "callback_data": f"tg:can:{t.id}"})
            buttons.append(row)
        return "\n".join(lines), buttons

    def _try_handle_task_history_nl(self, text: str, *, chat_id: int) -> dict[str, Any] | None:
        cleaned_guard = _NEGATED_ACTION_PHRASE_RE.sub(" ", text)
        if _POSITIVE_MUTATION_VERB_RE.search(cleaned_guard):
            return None

        task_id_match = _EXPLICIT_TASK_ID_RE.search(text)
        if task_id_match and _HISTORY_CUE_RE.search(text):
            tid = task_id_match.group(1)
            self._cmd_task_detail(tid, chat_id=chat_id)
            return {"handled": "nl_task_detail", "task_id": tid, "read_only": True}

        if _LAST_FAIL_RE.search(text):
            failed_tasks = self._fetch_tasks(limit=1, status="failed")
            if not failed_tasks:
                self._safe_send(chat_id=chat_id, text="No failed tasks found in history.")
                return {"handled": "nl_last_task_failure", "count": 0, "read_only": True}
            target = failed_tasks[0]
            audits = self._audit.list_events(task_id=target.id, limit=10)
            detail = self.format_task_summary(target, detailed=True)
            if audits:
                audit_lines = ["Recent Audit Events:"]
                for ev in audits[-4:]:
                    audit_lines.append(
                        f"  - {ev.timestamp} {ev.event_type} ({ev.decision or '-'}) [{ev.actor_id}]"
                    )
                detail = f"{detail}\n" + "\n".join(audit_lines)
            self._safe_send(chat_id=chat_id, text=detail)
            return {"handled": "nl_last_task_failure", "task_id": target.id, "read_only": True}

        if (
            _HISTORY_QUERY_RE.search(text)
            and _HISTORY_CUE_RE.search(text)
            and not _NON_DIAGNOSTIC_DOMAIN_RE.search(text)
        ):
            lower = text.lower()
            status_filter: str | None = None
            if any(w in lower for w in ("failed", "failure", "failures", "error", "errors")):
                status_filter = "failed"
            elif any(w in lower for w in ("completed", "succeeded", "successful")):
                status_filter = "completed"
            elif any(w in lower for w in ("pending", "awaiting", "running", "in-progress")):
                status_filter = "pending"

            default_count = 5 if status_filter == "failed" else 8
            count = self._extract_requested_count(text, default=default_count)
            tasks = self._fetch_tasks(limit=count, status=status_filter)
            if not tasks:
                label = status_filter or "matching"
                self._safe_send(chat_id=chat_id, text=f"No {label} tasks found.")
                return {
                    "handled": "nl_task_history",
                    "status_filter": status_filter,
                    "count": 0,
                    "read_only": True,
                }
            heading = (
                f"Read-Only Task Diagnostics (filter={status_filter or 'all'}, count={len(tasks)}):"
            )
            body, buttons = self._format_task_history_lines(tasks, heading=heading, include_steps=True)
            self._safe_send(
                chat_id=chat_id,
                text=body,
                reply_markup={"inline_keyboard": buttons} if buttons else None,
            )
            return {
                "handled": "nl_task_history",
                "status_filter": status_filter,
                "count": len(tasks),
                "read_only": True,
            }

        return None

    def _cmd_tasks(self, status_filter: str, *, chat_id: int) -> None:
        tokens = status_filter.strip().split()
        raw_status: str | None = None
        limit = 8
        for tok in tokens:
            if tok.isdigit():
                limit = max(1, min(int(tok), 20))
            elif raw_status is None:
                raw_status = tok.lower()
        if raw_status == "failed" and len(tokens) == 1:
            limit = 5
        try:
            tasks = self._fetch_tasks(limit=limit, status=raw_status)
        except ValueError:
            self._safe_send(
                chat_id=chat_id,
                text=(
                    f"Unsupported status filter '{raw_status}'. "
                    "Valid filters: all, completed, failed, pending, partial, cancelled, awaiting_approval, planned."
                ),
            )
            return
        if not tasks:
            self._safe_send(chat_id=chat_id, text="No matching tasks found.")
            return
        heading = (
            f"Recent Tasks (filter={raw_status or 'all'}, count={len(tasks)}):"
        )
        body, buttons = self._format_task_history_lines(tasks, heading=heading, include_steps=True)
        self._safe_send(
            chat_id=chat_id,
            text=body,
            reply_markup={"inline_keyboard": buttons} if buttons else None,
        )

    def _cmd_task_detail(self, arg: str, *, chat_id: int) -> None:
        tid = arg.split()[0] if arg.strip() else ""
        if not tid:
            self._safe_send(chat_id=chat_id, text="Usage: /task <task_id>")
            return
        task = self._get_task(tid)
        if task is None:
            self._safe_send(chat_id=chat_id, text=f"Task '{tid}' not found.")
            return
        text = self.format_task_summary(task, detailed=True)
        audits = self._audit.list_events(task_id=task.id, limit=10)
        if audits:
            audit_lines = ["Audit Events:"]
            for ev in audits[-5:]:
                audit_lines.append(
                    f"  - {ev.timestamp} {ev.event_type} ({ev.decision or '-'})"
                )
            text = f"{text}\n" + "\n".join(audit_lines)
        self._safe_send(chat_id=chat_id, text=text)

    def _cmd_schedule(self, arg: str, *, chat_id: int) -> None:
        lower = arg.strip().lower()
        if lower == "briefing":
            brief = self._daily.generate_daily_briefing()
            self._safe_send(chat_id=chat_id, text=f"Daily Briefing:\n{json.dumps(brief, indent=2)}")
            return
        if lower.startswith("remind "):
            body = arg.strip()[7:].strip()
            if "|" in body:
                when_part, title_part = [p.strip() for p in body.split("|", 1)]
            else:
                when_part, title_part = "tomorrow 09:00", body
            if not title_part:
                self._safe_send(chat_id=chat_id, text="Usage: /schedule remind <when> | <title>")
                return
            rem = self._daily.create_reminder(title=title_part, remind_at=when_part)
            self._safe_send(
                chat_id=chat_id,
                text=(
                    f"Reminder created: {rem['id']}\n"
                    f"Title: {rem['title']}\nDue (UTC): {rem['remind_at_utc']}"
                ),
            )
            return

        rems = self._daily.list_reminders()[:6]
        events = self._daily.list_events()[:6]
        sched_msgs = self._scheduled_messaging.list_jobs()[:6]
        lines = [
            f"Schedule Overview (Reminders={len(rems)}, Events={len(events)}, Scheduled Messages={len(sched_msgs)}):"
        ]
        for r in rems:
            lines.append(f"- Reminder {r['id']}: {r['title']} [{r['status']}] @ {r['remind_at_utc']}")
        for ev in events:
            lines.append(f"- Event {ev['id']}: {ev['title']} @ {ev['start_at_utc']}")
        for j in sched_msgs:
            lines.append(f"- Scheduled Msg {j['id']} -> {j['conversation_id']} [{j['status']}] @ {j['scheduled_for_utc']}")
        lines.append("\nTip: '/schedule briefing' or '/schedule remind tomorrow 09:00 | Call advisor'")
        self._safe_send(chat_id=chat_id, text="\n".join(lines))

    def _cmd_approvals(self, *, user_id: int, chat_id: int) -> None:
        pending = [a for a in self._store.list_approvals() if a.status == ApprovalStatus.PENDING]
        if not pending:
            self._safe_send(chat_id=chat_id, text="No pending approvals.")
            return
        for apr in pending[:6]:
            sess = self.approvals.ensure_stage1_session(
                apr, telegram_user_id=user_id, telegram_chat_id=chat_id
            )
            text, markup = self.approvals.build_stage1_prompt(apr, sess)
            sent = self._safe_send(chat_id=chat_id, text=text, reply_markup=markup)
            if sent and sent[0].get("message_id"):
                self.approvals.attach_message_id(sess["id"], int(sent[0]["message_id"]))

    def _cmd_health(self, *, chat_id: int) -> None:
        health = self._operational_health()
        tg = self.status()
        comps = health.get("components") or {}
        lines = [
            f"Operational Health: {str(health.get('status')).upper()}",
            f"Database: {comps.get('database', {}).get('state', 'unknown')} ({comps.get('database', {}).get('journal_mode', '-')})",
            f"SentinelAgent: {comps.get('sentinelagent', {}).get('state', 'unknown')} (mode={comps.get('sentinelagent', {}).get('mode', '-')})",
            f"Scheduler Worker: {health.get('worker_status', 'unknown')}",
            f"Pending Outcomes: {comps.get('pending_outcomes', {}).get('count', 0)}",
            f"Telegram Bot: status={tg['status']} polling={tg['polling_enabled']} last_update_id={tg['last_update_id']}",
            f"Notifications: pending={tg['notifications']['pending']} retry_wait={tg['notifications']['retry_wait']} sent={tg['notifications']['sent']}",
        ]
        self._safe_send(chat_id=chat_id, text="\n".join(lines))

    def _run_nl_task(
        self,
        command_text: str,
        *,
        user_id: int,
        chat_id: int,
        forced_agent_id: str | None = None,
    ) -> dict[str, Any]:
        sess = self._get_user_session(user_id)
        pinned = forced_agent_id or sess.get("selected_agent_id")
        effective_cmd = command_text
        if pinned and not forced_agent_id:
            label = str(pinned).replace("-agent", "").title()
            if label.lower() not in command_text.lower():
                effective_cmd = f"Ask the {label} Agent: {command_text}"

        task = self._submit_command(effective_cmd)
        self._upsert_user_session(user_id, last_task_id=task.id)
        self._deliver_task_outcome_to_telegram(
            task, user_id=user_id, chat_id=chat_id
        )
        return {"task_id": task.id, "status": task.status.value, "trace_id": task.trace_id}

    def _workspace_result(self, task: TaskRecord) -> str | None:
        """Show only verified single-step results, never arbitrary tool output."""
        if task.status != TaskStatus.COMPLETED or len(task.steps) != 1:
            return None
        step = task.steps[0]
        if step.agent_id != "computer-agent" or step.status != StepStatus.COMPLETED:
            return None
        output = step.output or {}

        def label(name: str) -> str:
            # Keep filenames on one line and strip bidirectional control characters.
            clean = "".join(c if c.isprintable() else " " for c in self._scrub(name))
            return clean if len(clean) <= 80 else clean[:79] + "…"

        if step.tool_name == "create_directory":
            path = output.get("relative_path")
            if isinstance(path, str) and path and (step.verification or {}).get("newly_created") is True:
                return f"✅ Folder created\n📁 {label(path)}"
        if step.tool_name != "list_workspace":
            return None
        entries = output.get("entries")
        if not isinstance(entries, list) or not all(
            isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and isinstance(item.get("is_dir"), bool)
            for item in entries
        ):
            return None
        if not entries:
            return "📂 No visible items in this folder."
        folders = sum(item["is_dir"] for item in entries)
        files = len(entries) - folders
        lines = [
            f"📂 {folders} folder{'s' if folders != 1 else ''} · {files} file{'s' if files != 1 else ''}"
        ]
        for item in entries[:15]:
            icon = "📁" if item["is_dir"] else "📄"
            lines.append(f"{icon} {label(item['name'])}")
        if len(entries) > 15:
            lines.append(f"… and {len(entries) - 15} more items")
        return "\n".join(lines)

    def format_task_summary(self, task: TaskRecord, *, detailed: bool = False) -> str:
        if (
            task.status == TaskStatus.FAILED
            and task.plan is not None
            and task.plan.routing_mode in {"unmatched", "greeting"}
        ):
            lines = [
                f"Unsupported Request — Task {task.id} ({task.status.value.upper()})",
                f"Trace: {task.trace_id}",
                f"Reason: {self._scrub(task.error_message or task.plan.unmatched_reason or 'Request not matched.')}",
                "No unrelated tools were executed. Try /help, /tasks, /tasks failed, /status, or an explicit agent command.",
            ]
            if detailed:
                lines.append(f"Created: {task.created_at} | Updated: {task.updated_at}")
            return "\n".join(lines)

        lines = [
            f"Task {task.id} — Status: {task.status.value.upper()}",
            f"Agent: {task.selected_agent_id} | Trace: {task.trace_id}",
        ]
        if not detailed:
            result = self._workspace_result(task)
            if result:
                return "\n".join([result, "", *lines])
        if detailed:
            lines.append(f"Created: {task.created_at} | Updated: {task.updated_at}")
            lines.append(f"Command: {self._scrub(task.command_text)}")
        if task.summary:
            lines.append(f"Summary: {self._scrub(task.summary)}")
        if task.error_message:
            lines.append(f"Error: {self._scrub(task.error_message)}")
        step_cap = task.steps if detailed else task.steps[:6]
        if step_cap:
            lines.append("Steps:")
            for st in step_cap:
                lines.append(
                    f"  {st.step_index + 1}. {st.title} ({st.id}) "
                    f"[{st.agent_id}/{st.tool_name}] -> {st.status.value}"
                )
                if detailed and st.target_resource:
                    lines.append(f"     Target: {self._scrub(st.target_resource)}")
                if detailed and st.error_message:
                    lines.append(f"     Error: {self._scrub(st.error_message)}")
                if detailed and st.verification:
                    lines.append(f"     Verification: {json.dumps(st.verification, sort_keys=True)[:220]}")
                if detailed and st.output:
                    out_preview = self._scrub(json.dumps(st.output, sort_keys=True))[:280]
                    lines.append(f"     Output: {out_preview}")
        return "\n".join(lines)

    def _deliver_task_outcome_to_telegram(
        self,
        task: TaskRecord,
        *,
        user_id: int,
        chat_id: int,
    ) -> None:
        self._safe_send(chat_id=chat_id, text=self.format_task_summary(task))
        if task.status == TaskStatus.AWAITING_APPROVAL:
            pending_aprs = [a for a in task.approvals if a.status == ApprovalStatus.PENDING]
            for apr in pending_aprs:
                sess = self.approvals.ensure_stage1_session(
                    apr, telegram_user_id=user_id, telegram_chat_id=chat_id
                )
                text, markup = self.approvals.build_stage1_prompt(apr, sess)
                sent = self._safe_send(chat_id=chat_id, text=text, reply_markup=markup)
                if sent and sent[0].get("message_id"):
                    self.approvals.attach_message_id(sess["id"], int(sent[0]["message_id"]))

    def _handle_callback_query(
        self,
        cq: dict[str, Any],
        *,
        user_id: int,
        chat_id: int,
        update_id: int,
    ) -> dict[str, Any]:
        cq_id = str(cq.get("id") or "")
        data = str(cq.get("data") or "")
        parts = data.split(":", 2)
        if len(parts) != 3 or parts[0] != "tg":
            if cq_id:
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(callback_query_id=cq_id, text="Invalid button data.")
            return {"callback": "invalid"}

        kind, arg = parts[1], parts[2]
        if kind == "cmd":
            if cq_id:
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(callback_query_id=cq_id)
            return self._handle_slash_command(f"/{arg}", user_id=user_id, chat_id=chat_id, update_id=update_id)

        if kind == "agt":
            if cq_id:
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(callback_query_id=cq_id)
            return self._cmd_agent(arg, user_id=user_id, chat_id=chat_id)

        if kind == "tsk":
            if cq_id:
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(callback_query_id=cq_id)
            self._cmd_task_detail(arg, chat_id=chat_id)
            return {"callback": "task_detail", "task_id": arg}

        if kind == "can":
            try:
                task = self._cancel_task(arg, f"operator:telegram:{user_id}")
                msg_out = f"Task {task.id} cancelled ({task.status.value})."
            except KeyError as exc:
                msg_out = str(exc)
            if cq_id:
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(callback_query_id=cq_id, text=msg_out[:180])
            self._safe_send(chat_id=chat_id, text=msg_out)
            return {"callback": "cancel", "task_id": arg}

        if kind in {"rev", "cnf", "rej"}:
            res = self.approvals.handle_callback(
                action=kind,
                token=arg,
                telegram_user_id=user_id,
                telegram_chat_id=chat_id,
                update_id=update_id,
                decide_fn=self._approve,
            )
            if not res.get("ok"):
                err_txt = str(res.get("error") or "Approval action rejected.")
                if cq_id:
                    with contextlib.suppress(Exception):
                        self.api.answer_callback_query(
                            callback_query_id=cq_id, text=err_txt[:180], show_alert=True
                        )
                self._safe_send(chat_id=chat_id, text=err_txt)
                return {"callback": kind, "ok": False, "error": err_txt}

            if cq_id:
                with contextlib.suppress(Exception):
                    self.api.answer_callback_query(
                        callback_query_id=cq_id,
                        text=str(res.get("toast") or "Updated"),
                    )

            stage = res.get("stage")
            if stage == "stage1_reviewed":
                sent = self._safe_send(
                    chat_id=chat_id,
                    text=res["message_text"],
                    reply_markup=res["reply_markup"],
                )
                if sent and sent[0].get("message_id"):
                    self.approvals.attach_message_id(res["session"]["id"], int(sent[0]["message_id"]))
                return {"callback": kind, "ok": True, "stage": stage}

            task = res.get("task")
            decided = res.get("approval")
            if stage == "confirmed" and task is not None:
                self._deliver_task_outcome_to_telegram(task, user_id=user_id, chat_id=chat_id)
                return {
                    "callback": kind,
                    "ok": True,
                    "stage": stage,
                    "task_status": task.status.value,
                    "approval_id": decided.id if decided else None,
                }
            if stage == "rejected":
                self._safe_send(
                    chat_id=chat_id,
                    text=(
                        f"Rejected action {decided.id if decided else ''}.\n"
                        f"Task status: {task.status.value if task else 'rejected'}"
                    ),
                )
                return {"callback": kind, "ok": True, "stage": stage}

        if cq_id:
            with contextlib.suppress(Exception):
                self.api.answer_callback_query(callback_query_id=cq_id, text="Unknown action.")
        return {"callback": "unknown"}

    # --- Notification Outbox & Call Timeout Management ---

    def target_chat_ids(self) -> tuple[int, ...]:
        if self._settings.telegram_allowed_chat_ids:
            return self._settings.telegram_allowed_chat_ids
        return self._settings.telegram_allowed_user_ids

    def enqueue_notification(
        self,
        *,
        event_type: str,
        severity: str,
        message_text: str,
        task_id: str | None = None,
        approval_id: str | None = None,
        trace_id: str | None = None,
        reply_markup: dict[str, Any] | None = None,
        dedup_key: str | None = None,
        chat_id: int | None = None,
    ) -> list[str]:
        """Persist a redacted Telegram notification for reliable delivery with retry/backoff."""
        if not self._settings.telegram_enabled or not self._settings.telegram_notifications_enabled:
            return []
        threshold = _NOTIFY_THRESHOLD.get(self._settings.telegram_notify_level, 2)
        sev_rank = _SEVERITY_RANK.get(severity, 2)
        if sev_rank < threshold:
            return []

        chats = (chat_id,) if chat_id is not None else self.target_chat_ids()
        if not chats:
            return []

        cleaned_text = self._scrub(message_text)
        markup_json = json.dumps(reply_markup) if reply_markup else None
        now = utc_now_iso()
        ids: list[str] = []
        with self._store.lock, self._store.connection:
            for cid in chats:
                dkey = f"{dedup_key}:{cid}" if dedup_key else None
                nid = f"tgn-{uuid.uuid4().hex[:12]}"
                try:
                    self._store.connection.execute(
                        """
                        INSERT INTO telegram_notifications (
                            id, event_type, severity, chat_id, task_id, approval_id, trace_id,
                            message_text, reply_markup_json, dedup_key, status,
                            attempt_count, max_attempts, next_attempt_at_utc,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, 5, ?, ?, ?)
                        """,
                        (
                            nid,
                            event_type,
                            severity,
                            cid,
                            task_id,
                            approval_id,
                            trace_id,
                            cleaned_text,
                            markup_json,
                            dkey,
                            now,
                            now,
                            now,
                        ),
                    )
                    ids.append(nid)
                except sqlite3.IntegrityError:
                    # Deduplicated notification already queued/sent
                    continue
        return ids

    def flush_notifications(self, *, now_utc: datetime | None = None, limit: int = 20) -> dict[str, int]:
        """Deliver due notifications from SQLite outbox respecting Retry-After and backoff."""
        if not self.is_configured:
            return {"sent": 0, "retried": 0, "failed": 0}
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = now.isoformat()
        with self._store.lock:
            rows = self._store.connection.execute(
                """
                SELECT * FROM telegram_notifications
                WHERE status IN ('pending', 'retry_wait') AND next_attempt_at_utc <= ?
                ORDER BY created_at ASC LIMIT ?
                """,
                (now_iso, max(1, limit)),
            ).fetchall()

        stats = {"sent": 0, "retried": 0, "failed": 0}
        for row in rows:
            item = dict(row)
            markup = json.loads(item["reply_markup_json"]) if item.get("reply_markup_json") else None
            attempts = int(item.get("attempt_count") or 0) + 1
            max_attempts = int(item.get("max_attempts") or 5)
            try:
                sent_msgs = self.api.send_message(
                    chat_id=int(item["chat_id"]),
                    text=str(item["message_text"]),
                    reply_markup=markup,
                )
                tg_mid = int(sent_msgs[0]["message_id"]) if sent_msgs and sent_msgs[0].get("message_id") else None
                with self._store.lock, self._store.connection:
                    self._store.connection.execute(
                        """
                        UPDATE telegram_notifications
                        SET status = 'sent', attempt_count = ?, telegram_message_id = ?,
                            last_error = NULL, updated_at = ?
                        WHERE id = ?
                        """,
                        (attempts, tg_mid, utc_now_iso(), item["id"]),
                    )
                self._update_bot_state(notifications_sent_delta=1)
                stats["sent"] += 1
            except (ConnectorAuthenticationError, ConnectorPermissionError) as exc:
                err = self._scrub(str(exc))[:300]
                with self._store.lock, self._store.connection:
                    self._store.connection.execute(
                        """
                        UPDATE telegram_notifications
                        SET status = 'failed', attempt_count = ?, last_error = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (attempts, err, utc_now_iso(), item["id"]),
                    )
                self._update_bot_state(notifications_failed_delta=1)
                stats["failed"] += 1
            except (MessagingRateLimitError, MessagingTransientError, Exception) as exc:
                err = self._scrub(str(exc))[:300]
                if attempts >= max_attempts:
                    with self._store.lock, self._store.connection:
                        self._store.connection.execute(
                            """
                            UPDATE telegram_notifications
                            SET status = 'failed', attempt_count = ?, last_error = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (attempts, err, utc_now_iso(), item["id"]),
                        )
                    self._update_bot_state(notifications_failed_delta=1)
                    stats["failed"] += 1
                else:
                    delay = (
                        float(exc.retry_after_seconds)
                        if isinstance(exc, MessagingRateLimitError)
                        else min(60.0, float(2 ** (attempts - 1)))
                    )
                    next_try = (now + timedelta(seconds=delay)).isoformat()
                    with self._store.lock, self._store.connection:
                        self._store.connection.execute(
                            """
                            UPDATE telegram_notifications
                            SET status = 'retry_wait', attempt_count = ?, next_attempt_at_utc = ?,
                                last_error = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (attempts, next_try, err, utc_now_iso(), item["id"]),
                        )
                    stats["retried"] += 1
        return stats

    def check_expired_call_approvals(self, *, now_utc: datetime | None = None) -> int:
        """Expire timed-out incoming call approvals cleanly without answering the call."""
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        pending = [
            a
            for a in self._store.list_approvals()
            if a.status == ApprovalStatus.PENDING and a.tool_name == "voice_answer_call"
        ]
        expired_count = 0
        for apr in pending:
            exp_dt = _parse_iso_utc(apr.expires_at)
            if exp_dt is None or now <= exp_dt:
                continue
            updated_apr = apr.model_copy(
                update={
                    "status": ApprovalStatus.EXPIRED,
                    "decided_at": now.isoformat(),
                    "decision_by": "system:timeout",
                    "decision_reason": "incoming_call_timeout",
                }
            )
            self._store.save_approval(updated_apr)
            task = self._get_task(apr.task_id)
            if task is not None and task.status == TaskStatus.AWAITING_APPROVAL:
                upd_steps = [
                    s.model_copy(
                        update={
                            "status": StepStatus.CANCELLED,
                            "error_message": "Incoming call approval timed out; call not answered.",
                            "updated_at": now.isoformat(),
                        }
                    )
                    if s.id == apr.step_id
                    else s
                    for s in task.steps
                ]
                self._store.save_task(
                    task.model_copy(
                        update={
                            "status": TaskStatus.CANCELLED,
                            "steps": upd_steps,
                            "error_message": "Incoming call timed out without operator approval (safe default: declined).",
                            "summary": "Incoming call was NOT answered because two-step Telegram approval timed out.",
                            "completed_at": now.isoformat(),
                            "updated_at": now.isoformat(),
                        }
                    )
                )
            with self._store.lock, self._store.connection:
                self._store.connection.execute(
                    """
                    UPDATE telegram_approval_sessions
                    SET stage = 'expired', updated_at = ?
                    WHERE approval_id = ? AND stage IN ('pending_review', 'stage1_reviewed')
                    """,
                    (now.isoformat(), apr.id),
                )
            trace_id = task.trace_id if task else "-"
            self._audit.record(
                trace_id=trace_id,
                task_id=apr.task_id,
                actor_id="telegram-command-centre",
                event_type="INCOMING_CALL_APPROVAL_TIMEOUT",
                decision="EXPIRED",
                details={"approval_id": apr.id, "safe_behavior": "declined_unanswered"},
            )
            self.enqueue_notification(
                event_type="incoming_call_expired",
                severity="important",
                task_id=apr.task_id,
                approval_id=apr.id,
                trace_id=trace_id,
                dedup_key=f"call_exp:{apr.id}",
                message_text=(
                    f"Incoming call approval {apr.id} timed out.\n"
                    "Safe default applied: call was NOT answered."
                ),
            )
            expired_count += 1
        return expired_count

    def check_health_transitions(self) -> None:
        """Notify operator on SentinelAgent outages or worker failures without flooding."""
        if not self.enabled:
            return
        try:
            health = self._operational_health()
        except Exception:
            return
        comps = health.get("components") or {}
        sent_healthy = comps.get("sentinelagent", {}).get("state") == "healthy"
        if self._last_sentinel_healthy is not None and self._last_sentinel_healthy and not sent_healthy:
            self.enqueue_notification(
                event_type="sentinelagent_unavailable",
                severity="critical",
                dedup_key=f"sentinel_down:{int(time.time() // 300)}",
                message_text=(
                    "SECURITY ALERT: SentinelAgent is unavailable.\n"
                    "All protected operations fail closed until connectivity recovers."
                ),
            )
        self._last_sentinel_healthy = sent_healthy

        wrk_state = str(health.get("worker_status") or "stopped")
        if self._last_worker_status == "running" and wrk_state in {"degraded", "failed"}:
            self.enqueue_notification(
                event_type="worker_problem",
                severity="critical",
                dedup_key=f"wrk_problem:{int(time.time() // 300)}",
                message_text=f"Background scheduler worker state changed to '{wrk_state}'.",
            )
        self._last_worker_status = wrk_state

    def notify_incoming_call(
        self,
        *,
        caller: str,
        call_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Trigger incoming call workflow notifying authorized operator on Telegram with timeout."""
        if self._trigger_incoming_call is None:
            raise RuntimeError("Incoming call workflow handler is not attached")
        res = self._trigger_incoming_call(
            caller, call_id, timeout_sec or self._settings.telegram_incoming_call_timeout_sec
        )
        apr: ApprovalRequest | None = res.get("approval")
        task: TaskRecord | None = res.get("task")
        if apr is not None:
            chats = self.target_chat_ids()
            users = self._settings.telegram_allowed_user_ids
            if chats and users:
                sess = self.approvals.ensure_stage1_session(
                    apr, telegram_user_id=users[0], telegram_chat_id=chats[0]
                )
                text, markup = self.approvals.build_stage1_prompt(apr, sess)
                self.enqueue_notification(
                    event_type="incoming_call",
                    severity="critical",
                    task_id=task.id if task else None,
                    approval_id=apr.id,
                    trace_id=task.trace_id if task else None,
                    dedup_key=f"incoming_call:{apr.id}",
                    message_text=f"INCOMING PHONE CALL from {caller}\n\n{text}",
                    reply_markup=markup,
                )
        return res

    def status(self) -> dict[str, Any]:
        """Return safe Telegram Mobile Command Centre status without exposing secrets."""
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM telegram_bot_state WHERE bot_name = ?",
                (self.BOT_NAME,),
            ).fetchone()
            recent_updates = self._store.connection.execute(
                """
                SELECT update_id, user_id, update_type, command_summary, status, processed_at
                FROM telegram_processed_updates
                ORDER BY processed_at DESC LIMIT 10
                """
            ).fetchall()
            notif_counts = self._store.connection.execute(
                "SELECT status, COUNT(*) AS cnt FROM telegram_notifications GROUP BY status"
            ).fetchall()
        bot_row = dict(row) if row else {}
        nc = {r["status"]: int(r["cnt"]) for r in notif_counts}
        cfg_err = self.configuration_error()
        return {
            "enabled": self.enabled,
            "configured": self.is_configured,
            "polling_enabled": bool(self.enabled and self._settings.telegram_polling_enabled),
            "configuration_error": cfg_err,
            "token_configured": bool((self._settings.telegram_bot_token or "").strip()),
            "token_valid_format": self.api.has_valid_token_format,
            "webhook_secret_configured": bool((self._settings.telegram_webhook_secret or "").strip()),
            "authorized_user_ids_count": len(self._settings.telegram_allowed_user_ids),
            "authorized_chat_ids_count": len(self.target_chat_ids()),
            "authorized_users_configured": bool(self._settings.telegram_allowed_user_ids),
            "bot_username": bot_row.get("bot_username"),
            "status": bot_row.get("status", "disabled" if not self.enabled else "stopped"),
            "last_update_id": int(bot_row.get("last_update_id") or 0),
            "last_poll_at": bot_row.get("last_poll_at"),
            "last_success_at": bot_row.get("last_success_at"),
            "last_error": bot_row.get("last_error") or cfg_err,
            "last_error_at": bot_row.get("last_error_at"),
            "updates_processed_total": int(bot_row.get("updates_processed_total") or 0),
            "unauthorized_attempts_total": int(bot_row.get("unauthorized_attempts_total") or 0),
            "pending_approval_sessions": self.approvals.list_pending_sessions(),
            "notifications": {
                "enabled": self._settings.telegram_notifications_enabled,
                "level": self._settings.telegram_notify_level,
                "pending": nc.get("pending", 0),
                "retry_wait": nc.get("retry_wait", 0),
                "sent": int(bot_row.get("notifications_sent_total") or 0),
                "failed": nc.get("failed", 0),
            },
            "recent_activity": [
                {
                    "update_id": r["update_id"],
                    "user_id": r["user_id"],
                    "type": r["update_type"],
                    "summary": self._scrub(str(r["command_summary"] or "")),
                    "status": r["status"],
                    "processed_at": r["processed_at"],
                }
                for r in recent_updates
            ],
        }


class TelegramPollingWorker:
    """Singleton asyncio long-polling + outbox recovery worker integrated with FastAPI lifespan."""

    def __init__(
        self,
        *,
        telegram_centre: TelegramMobileCommandCentre,
        poll_timeout_sec: int = 25,
        poll_interval_sec: float = 0.5,
    ) -> None:
        self._tg = telegram_centre
        self._poll_timeout_sec = max(0, int(poll_timeout_sec))
        self._poll_interval_sec = max(0.02, float(poll_interval_sec))
        self._tick_lock = RLock()
        self._stop_event = Event()
        self._async_stop: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None
        self._backoff_sec: float = 0.0
        self._initialized_bot = False

    def _ensure_bot_initialized(self) -> None:
        if self._initialized_bot:
            return
        me = self._tg.api.get_me()
        username = str(me.get("username") or "")
        if username:
            self._tg._update_bot_state(bot_username=f"@{username}")
        with contextlib.suppress(Exception):
            self._tg.api.delete_webhook(drop_pending_updates=False)
        with contextlib.suppress(Exception):
            self._tg.api.set_my_commands(_BOT_COMMANDS_SPEC)
        self._initialized_bot = True

    def poll_once(self) -> dict[str, Any]:
        """Run one non-overlapping polling, expiry-check, and notification flush cycle."""
        if self._stop_event.is_set():
            return {"skipped": "stopping"}
        if not self._tg.enabled:
            self._tg._update_bot_state(status="disabled", polling_enabled=0)
            return {"skipped": "disabled"}
        cfg_err = self._tg.configuration_error()
        if cfg_err:
            self._tg._update_bot_state(
                status="misconfigured",
                polling_enabled=0,
                last_error=cfg_err,
                last_error_at=utc_now_iso(),
            )
            return {"skipped": "misconfigured", "error": cfg_err}

        with self._tick_lock:
            if self._stop_event.is_set():
                return {"skipped": "stopping"}
            now_iso = utc_now_iso()
            processed = 0
            duplicates = 0
            updates_seen = 0
            try:
                if self._tg._settings.telegram_polling_enabled:
                    self._ensure_bot_initialized()
                    offset = self._tg.get_last_offset()
                    updates = self._tg.api.get_updates(
                        offset=offset if offset > 0 else None,
                        timeout_sec=self._poll_timeout_sec,
                    )
                    updates_seen = len(updates)
                    for upd in updates:
                        res = self._tg.process_update(upd)
                        if res.get("duplicate"):
                            duplicates += 1
                        else:
                            processed += 1

                expired_calls = self._tg.check_expired_call_approvals()
                self._tg.check_health_transitions()
                notif_stats = self._tg.flush_notifications()
                self._backoff_sec = 0.0
                running_status = (
                    "running" if self._task is not None and not self._task.done() else "idle"
                )
                self._tg._update_bot_state(
                    status=running_status,
                    last_poll_at=now_iso,
                    last_success_at=now_iso,
                    last_error=None,
                    last_error_at=None,
                )
                return {
                    "updates_seen": updates_seen,
                    "processed": processed,
                    "duplicates": duplicates,
                    "expired_calls": expired_calls,
                    "notifications": notif_stats,
                }
            except ConnectorAuthenticationError as exc:
                err_msg = self._tg._scrub(str(exc))[:300]
                self._tg._update_bot_state(
                    status="misconfigured",
                    last_poll_at=now_iso,
                    last_error=err_msg,
                    last_error_at=now_iso,
                )
                self._backoff_sec = 30.0
                return {"error": err_msg, "fatal_auth": True}
            except MessagingRateLimitError as exc:
                err_msg = self._tg._scrub(str(exc))[:300]
                self._tg._update_bot_state(
                    status="degraded",
                    last_poll_at=now_iso,
                    last_error=err_msg,
                    last_error_at=now_iso,
                )
                self._backoff_sec = min(60.0, max(1.0, float(exc.retry_after_seconds)))
                return {"error": err_msg, "retry_after_sec": self._backoff_sec}
            except (MessagingTransientError, Exception) as exc:
                err_msg = self._tg._scrub(f"{type(exc).__name__}: {exc}")[:300]
                self._tg._update_bot_state(
                    status="degraded",
                    last_poll_at=now_iso,
                    last_error=err_msg,
                    last_error_at=now_iso,
                )
                self._backoff_sec = min(30.0, max(1.0, (self._backoff_sec * 2.0) or 1.0))
                return {"error": err_msg, "backoff_sec": self._backoff_sec}

    async def start(self) -> None:
        if not self._tg.enabled:
            self._tg._update_bot_state(status="disabled", polling_enabled=0)
            return
        cfg_err = self._tg.configuration_error()
        if cfg_err:
            self._tg._update_bot_state(
                status="misconfigured",
                polling_enabled=0,
                last_error=cfg_err,
                last_error_at=utc_now_iso(),
            )
            logger.warning("Telegram Mobile Command Centre misconfigured: %s", cfg_err)
            return
        if not self._tg._settings.telegram_polling_enabled:
            self._tg._update_bot_state(status="webhook_mode", polling_enabled=0)
            return
        if self._task is not None and not self._task.done():
            return

        self._stop_event.clear()
        self._async_stop = asyncio.Event()
        self._tg._update_bot_state(status="running", polling_enabled=1)
        self._task = asyncio.create_task(self._loop(), name="sentinel-personal-ai-telegram-poller")
        logger.info("Telegram Mobile Command Centre polling worker started")

    async def _loop(self) -> None:
        assert self._async_stop is not None
        while not self._stop_event.is_set():
            await asyncio.to_thread(self.poll_once)
            if self._stop_event.is_set():
                break
            wait_sec = max(self._poll_interval_sec, self._backoff_sec)
            try:
                await asyncio.wait_for(self._async_stop.wait(), timeout=wait_sec)
            except TimeoutError:
                continue

    async def stop(self, *, timeout_sec: float = 5.0) -> None:
        self._stop_event.set()
        if self._async_stop is not None:
            self._async_stop.set()
        task = self._task
        self._task = None
        if task is not None:
            try:
                await asyncio.wait_for(task, timeout=timeout_sec)
            except TimeoutError:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        if self._tg.enabled and self._tg.configuration_error() is None:
            with contextlib.suppress(Exception):
                self._tg._update_bot_state(status="stopped")

    def request_stop_and_wait(self) -> None:
        self._stop_event.set()
        if self._async_stop is not None:
            with contextlib.suppress(RuntimeError):
                self._async_stop.set()
        with self._tick_lock:
            pass

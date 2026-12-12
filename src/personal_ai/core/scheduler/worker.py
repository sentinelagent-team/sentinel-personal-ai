"""Reliable asyncio + SQLite background worker for daily reminders and scheduled messages."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from threading import Event, RLock
from typing import Any

from personal_ai.core.audit.manager import AuditManager
from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso
from personal_ai.integrations.daily.scheduler import DailyAssistantStore
from personal_ai.integrations.messaging.scheduled import ScheduledMessagingService

logger = logging.getLogger(__name__)


class BackgroundSchedulingWorker:
    """Polls due reminders and scheduled messages safely with persistent health state."""

    WORKER_NAME = "primary_scheduler"

    def __init__(
        self,
        *,
        store: SQLiteStore,
        daily_store: DailyAssistantStore,
        scheduled_messaging: ScheduledMessagingService,
        audit: AuditManager,
        enabled: bool = True,
        poll_interval_sec: float = 1.0,
        claim_lease_sec: float = 30.0,
        worker_id: str | None = None,
        on_reminder_fire: Callable[[dict[str, Any]], None] | None = None,
        on_cycle_summary: Callable[[dict[str, Any], list[dict[str, Any]]], None] | None = None,
    ) -> None:
        self._store = store
        self._daily = daily_store
        self._scheduled_messaging = scheduled_messaging
        self._audit = audit
        self.enabled = bool(enabled)
        self.poll_interval_sec = max(0.02, float(poll_interval_sec))
        self.claim_lease_sec = max(1.0, float(claim_lease_sec))
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:10]}"
        self._on_reminder_fire = on_reminder_fire
        self._on_cycle_summary = on_cycle_summary

        self._tick_lock = RLock()
        self._stop_event = Event()
        self._async_stop: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

        self._init_state_row()

    def set_reminder_callback(self, callback: Callable[[dict[str, Any]], None] | None) -> None:
        """Register an optional delivery hook invoked when each reminder fires."""
        self._on_reminder_fire = callback

    def set_cycle_callback(
        self, callback: Callable[[dict[str, Any], list[dict[str, Any]]], None] | None
    ) -> None:
        """Register an optional callback receiving tick stats and updated scheduled message jobs."""
        self._on_cycle_summary = callback

    def _init_state_row(self) -> None:
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO background_worker_state (
                    worker_name, worker_id, status, started_at, updated_at
                ) VALUES (?, ?, 'stopped', NULL, ?)
                ON CONFLICT(worker_name) DO UPDATE SET
                    worker_id = excluded.worker_id,
                    status = 'stopped',
                    updated_at = excluded.updated_at
                """,
                (self.WORKER_NAME, self.worker_id, now),
            )

    def _record_state_update(
        self,
        *,
        status: str | None = None,
        started_at: str | None = None,
        last_tick_at: str | None = None,
        last_success_at: str | None = None,
        last_error: str | None = None,
        clear_error: bool = False,
        last_error_at: str | None = None,
        reminders_fired_delta: int = 0,
        reminders_failed_delta: int = 0,
        messages_sent_delta: int = 0,
        messages_retried_delta: int = 0,
        messages_reauth_delta: int = 0,
        messages_failed_delta: int = 0,
        recovered_claims_delta: int = 0,
    ) -> None:
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE background_worker_state
                SET worker_id = ?,
                    status = COALESCE(?, status),
                    started_at = COALESCE(?, started_at),
                    last_tick_at = COALESCE(?, last_tick_at),
                    last_success_at = COALESCE(?, last_success_at),
                    last_error = CASE WHEN ? THEN NULL ELSE COALESCE(?, last_error) END,
                    last_error_at = COALESCE(?, last_error_at),
                    reminders_fired_total = reminders_fired_total + ?,
                    reminders_failed_total = reminders_failed_total + ?,
                    messages_sent_total = messages_sent_total + ?,
                    messages_retried_total = messages_retried_total + ?,
                    messages_reauth_required_total = messages_reauth_required_total + ?,
                    messages_failed_total = messages_failed_total + ?,
                    recovered_claims_total = recovered_claims_total + ?,
                    updated_at = ?
                WHERE worker_name = ?
                """,
                (
                    self.worker_id,
                    status,
                    started_at,
                    last_tick_at,
                    last_success_at,
                    1 if clear_error else 0,
                    last_error,
                    last_error_at,
                    reminders_fired_delta,
                    reminders_failed_delta,
                    messages_sent_delta,
                    messages_retried_delta,
                    messages_reauth_delta,
                    messages_failed_delta,
                    recovered_claims_delta,
                    now,
                    self.WORKER_NAME,
                ),
            )

    def recover_stale_claims(self, *, now_utc: datetime | None = None) -> dict[str, int]:
        """Recover abandoned reminder or scheduled-message claims left by a crashed worker."""
        rem_rec = self._daily.recover_stale_claims(now_utc=now_utc, audit=self._audit)
        msg_rec = self._scheduled_messaging.recover_stale_claims(now_utc=now_utc)
        total = rem_rec + msg_rec
        if total > 0:
            self._record_state_update(recovered_claims_delta=total)
        return {"reminders": rem_rec, "scheduled_messages": msg_rec, "total": total}

    def run_once(self, *, now_utc: datetime | None = None) -> dict[str, Any]:
        """Execute one synchronous non-overlapping polling & recovery pass."""
        if self._stop_event.is_set():
            return {"skipped": "stopping"}

        with self._tick_lock:
            if self._stop_event.is_set():
                return {"skipped": "stopping"}

            tick_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
            tick_iso = tick_now.isoformat()
            trace_id = f"trace-wrk-{uuid.uuid4().hex[:10]}"
            try:
                recovered = self.recover_stale_claims(now_utc=tick_now)
                fired_reminders = self._daily.poll_due_reminders(
                    now_utc=tick_now,
                    worker_id=self.worker_id,
                    claim_lease_sec=self.claim_lease_sec,
                    on_fire=self._on_reminder_fire,
                    audit=self._audit,
                )
                msg_stats = self._scheduled_messaging.process_due_messages(
                    now_utc=tick_now,
                    worker_id=self.worker_id,
                    claim_lease_sec=self.claim_lease_sec,
                )
                running_flag = (
                    "running"
                    if self._task is not None and not self._task.done()
                    else None
                )
                self._record_state_update(
                    status=running_flag,
                    last_tick_at=tick_iso,
                    last_success_at=tick_iso,
                    clear_error=True,
                    reminders_fired_delta=len(fired_reminders),
                    messages_sent_delta=int(msg_stats["sent"]),
                    messages_retried_delta=int(msg_stats["retried"]),
                    messages_reauth_delta=int(msg_stats["reauth_required"]),
                    messages_failed_delta=int(msg_stats["failed"]),
                )
                summary = {
                    "trace_id": trace_id,
                    "worker_id": self.worker_id,
                    "tick_at": tick_iso,
                    "recovered": recovered,
                    "reminders_fired": len(fired_reminders),
                    "scheduled_messages": {
                        k: msg_stats[k]
                        for k in ("claimed", "sent", "retried", "reauth_required", "failed")
                    },
                }
                if len(fired_reminders) or msg_stats["claimed"] or recovered["total"]:
                    logger.info("Background worker cycle processed work", extra=summary)
                if self._on_cycle_summary is not None:
                    with contextlib.suppress(Exception):
                        self._on_cycle_summary(summary, list(msg_stats.get("jobs") or []))
                return summary
            except Exception as exc:
                err_iso = utc_now_iso()
                err_msg = f"{type(exc).__name__}: {exc}"[:500]
                if self._on_cycle_summary is not None:
                    with contextlib.suppress(Exception):
                        self._on_cycle_summary(
                            {"trace_id": trace_id, "worker_id": self.worker_id, "error": err_msg},
                            [],
                        )
                with contextlib.suppress(Exception):
                    self._record_state_update(
                        status="degraded",
                        last_tick_at=tick_iso,
                        last_error=err_msg,
                        last_error_at=err_iso,
                    )
                    self._audit.record(
                        trace_id=trace_id,
                        actor_id=self.worker_id,
                        event_type="BACKGROUND_WORKER_ERROR",
                        decision="ERROR",
                        details={"error": err_msg},
                    )
                logger.exception(
                    "Background worker tick failed",
                    extra={"worker_id": self.worker_id, "trace_id": trace_id, "error": err_msg},
                )
                return {"trace_id": trace_id, "worker_id": self.worker_id, "error": err_msg}

    async def start(self) -> None:
        """Start the background asyncio loop if enabled and not already running."""
        if not self.enabled:
            self._record_state_update(status="disabled")
            return
        if self._task is not None and not self._task.done():
            return

        self._stop_event.clear()
        self._async_stop = asyncio.Event()
        now_iso = utc_now_iso()
        # Run startup stale-claim recovery cleanly in worker thread before entering steady loop
        await asyncio.to_thread(self.recover_stale_claims)
        self._record_state_update(status="running", started_at=now_iso, clear_error=True)
        self._task = asyncio.create_task(self._loop(), name="sentinel-personal-ai-scheduler")
        logger.info(
            "Background scheduling worker started",
            extra={
                "worker_id": self.worker_id,
                "poll_interval_sec": self.poll_interval_sec,
                "claim_lease_sec": self.claim_lease_sec,
            },
        )

    async def _loop(self) -> None:
        assert self._async_stop is not None
        while not self._stop_event.is_set():
            await asyncio.to_thread(self.run_once)
            if self._stop_event.is_set():
                break
            try:
                await asyncio.wait_for(self._async_stop.wait(), timeout=self.poll_interval_sec)
            except TimeoutError:
                continue

    async def stop(self, *, timeout_sec: float = 5.0) -> None:
        """Signal graceful stop and await any in-flight tick completion."""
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
        with contextlib.suppress(Exception):
            self._record_state_update(status="stopped")
        logger.info("Background scheduling worker stopped", extra={"worker_id": self.worker_id})

    def request_stop_and_wait(self) -> None:
        """Synchronous shutdown helper called by centre.close() so SQLite closes cleanly."""
        self._stop_event.set()
        if self._async_stop is not None:
            with contextlib.suppress(RuntimeError):
                self._async_stop.set()
        # Drain any active run_once call before closing SQLite connection
        with self._tick_lock:
            pass

    def status(self) -> dict[str, Any]:
        """Return live + SQLite-persisted worker health and queue visibility."""
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM background_worker_state WHERE worker_name = ?",
                (self.WORKER_NAME,),
            ).fetchone()
            rem_pending = self._store.connection.execute(
                "SELECT COUNT(*) FROM daily_reminders WHERE status IN ('pending', 'retry_wait')"
            ).fetchone()[0]
            msg_counts = self._store.connection.execute(
                """
                SELECT status, COUNT(*) AS cnt
                FROM scheduled_messages
                GROUP BY status
                """
            ).fetchall()
        state = dict(row) if row else {}
        live_running = self._task is not None and not self._task.done()
        return {
            "enabled": self.enabled,
            "worker_name": self.WORKER_NAME,
            "worker_id": state.get("worker_id", self.worker_id),
            "status": "running" if live_running else state.get("status", "stopped"),
            "live_task_active": live_running,
            "poll_interval_sec": self.poll_interval_sec,
            "claim_lease_sec": self.claim_lease_sec,
            "started_at": state.get("started_at"),
            "last_tick_at": state.get("last_tick_at"),
            "last_success_at": state.get("last_success_at"),
            "last_error": state.get("last_error"),
            "last_error_at": state.get("last_error_at"),
            "counters": {
                "reminders_fired_total": int(state.get("reminders_fired_total") or 0),
                "reminders_failed_total": int(state.get("reminders_failed_total") or 0),
                "messages_sent_total": int(state.get("messages_sent_total") or 0),
                "messages_retried_total": int(state.get("messages_retried_total") or 0),
                "messages_reauth_required_total": int(
                    state.get("messages_reauth_required_total") or 0
                ),
                "messages_failed_total": int(state.get("messages_failed_total") or 0),
                "recovered_claims_total": int(state.get("recovered_claims_total") or 0),
            },
            "queues": {
                "pending_reminders": int(rem_pending),
                "scheduled_messages": {r["status"]: int(r["cnt"]) for r in msg_counts},
            },
        }

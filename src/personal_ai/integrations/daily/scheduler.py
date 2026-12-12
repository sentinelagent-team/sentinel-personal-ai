"""SQLite-backed timezone-aware personal task, reminder, and calendar scheduler."""

from __future__ import annotations

import calendar
import logging
import re
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso

logger = logging.getLogger(__name__)


def resolve_zoneinfo(tz_name: str | None, fallback: str = "UTC") -> tuple[str, tzinfo]:
    """Resolve an IANA timezone string cleanly, falling back safely if tzdata/key is unavailable."""
    candidate = (tz_name or fallback or "UTC").strip()
    for key in (candidate, fallback, "UTC"):
        try:
            return key, ZoneInfo(key)
        except (ZoneInfoNotFoundError, ModuleNotFoundError):
            continue
    return "UTC", timezone.utc


def _add_months(dt: datetime, months: int) -> datetime:
    month = dt.month - 1 + months
    year = dt.year + month // 12
    month = month % 12 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def compute_next_recurrence(iso_ts: str, recurrence_rule: str, tz_name: str = "UTC") -> str | None:
    """Compute next ISO-8601 UTC occurrence for daily/weekly/monthly rules."""
    rule = (recurrence_rule or "").strip().lower()
    if not rule or rule in {"none", "once"}:
        return None
    dt = parse_datetime_to_utc(iso_ts, tz_name=tz_name)
    _, tz = resolve_zoneinfo(tz_name)
    local_dt = dt.astimezone(tz)
    if rule == "daily":
        next_local = local_dt + timedelta(days=1)
    elif rule == "weekdays":
        next_local = local_dt + timedelta(days=1)
        while next_local.weekday() >= 5:
            next_local += timedelta(days=1)
    elif rule == "weekly":
        next_local = local_dt + timedelta(weeks=1)
    elif rule == "monthly":
        next_local = _add_months(local_dt, 1)
    else:
        return None
    return next_local.astimezone(timezone.utc).isoformat()


def parse_datetime_to_utc(
    raw: str | None,
    *,
    tz_name: str = "UTC",
    default_offset_hours: int = 24,
) -> datetime:
    """Parse ISO-8601 or natural phrases ('tomorrow 09:00', 'in 15m') into UTC datetime."""
    _, tz = resolve_zoneinfo(tz_name)
    now_utc = datetime.now(timezone.utc)
    if not raw or not str(raw).strip():
        return now_utc + timedelta(hours=default_offset_hours)

    text = str(raw).strip()
    lower = text.lower()

    m_rel = re.fullmatch(r"in\s+(\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)", lower)
    if m_rel:
        val = int(m_rel.group(1))
        unit = m_rel.group(2)[0]
        delta = {"s": timedelta(seconds=val), "m": timedelta(minutes=val), "h": timedelta(hours=val), "d": timedelta(days=val)}[unit]
        return now_utc + delta

    if lower.startswith("tomorrow"):
        base_local = now_utc.astimezone(tz) + timedelta(days=1)
        m_time = re.search(r"(\d{1,2}):(\d{2})", lower)
        hour, minute = (int(m_time.group(1)), int(m_time.group(2))) if m_time else (9, 0)
        target_local = base_local.replace(hour=min(23, hour), minute=min(59, minute), second=0, microsecond=0)
        return target_local.astimezone(timezone.utc)

    if lower.startswith("today"):
        base_local = now_utc.astimezone(tz)
        m_time = re.search(r"(\d{1,2}):(\d{2})", lower)
        hour, minute = (int(m_time.group(1)), int(m_time.group(2))) if m_time else (18, 0)
        target_local = base_local.replace(hour=min(23, hour), minute=min(59, minute), second=0, microsecond=0)
        return target_local.astimezone(timezone.utc)

    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz)
    return parsed.astimezone(timezone.utc)


class DailyAssistantStore:
    """Thread-safe personal task, reminder, and schedule service backed by SQLiteStore."""

    def __init__(
        self,
        store: SQLiteStore,
        *,
        default_timezone: str = "UTC",
        audit: Any | None = None,
        claim_lease_sec: float = 30.0,
        retry_base_backoff_sec: float = 1.0,
        retry_max_backoff_sec: float = 60.0,
        default_max_attempts: int = 3,
    ) -> None:
        self._store = store
        self.default_timezone, _ = resolve_zoneinfo(default_timezone)
        self._audit = audit
        self._claim_lease_sec = float(claim_lease_sec)
        self._retry_base_backoff_sec = float(retry_base_backoff_sec)
        self._retry_max_backoff_sec = float(retry_max_backoff_sec)
        self._default_max_attempts = max(1, int(default_max_attempts))

    # --- Tasks ---

    def create_task(
        self,
        *,
        title: str,
        notes: str = "",
        due_at: str | None = None,
        tz_name: str | None = None,
        priority: str = "normal",
        recurrence_rule: str | None = None,
    ) -> dict[str, Any]:
        tz, _ = resolve_zoneinfo(tz_name, self.default_timezone)
        due_utc = parse_datetime_to_utc(due_at, tz_name=tz).isoformat() if due_at else None
        task_id = f"dtask-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        prio = priority if priority in {"low", "normal", "high", "urgent"} else "normal"
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO daily_tasks (
                    id, title, notes, due_at, timezone, priority,
                    recurrence_rule, status, completed_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?)
                """,
                (task_id, title.strip(), notes.strip(), due_utc, tz, prio, recurrence_rule, now, now),
            )
        return self.get_task(task_id) or {}

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM daily_tasks WHERE id = ?", (task_id,)
            ).fetchone()
        return self._serialize_task(dict(row)) if row else None

    def update_task(
        self,
        task_id: str,
        *,
        title: str | None = None,
        notes: str | None = None,
        due_at: str | None = None,
        priority: str | None = None,
        recurrence_rule: str | None = None,
        status: str | None = None,
        tz_name: str | None = None,
    ) -> dict[str, Any] | None:
        existing = self.get_task(task_id)
        if existing is None:
            return None
        tz, _ = resolve_zoneinfo(tz_name or existing["timezone"], self.default_timezone)
        new_due = (
            parse_datetime_to_utc(due_at, tz_name=tz).isoformat()
            if due_at is not None
            else existing["due_at"]
        )
        new_status = status if status in {"pending", "in_progress", "completed"} else existing["status"]
        completed_at = utc_now_iso() if new_status == "completed" and not existing["completed_at"] else existing["completed_at"]
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE daily_tasks SET
                    title = ?, notes = ?, due_at = ?, timezone = ?, priority = ?,
                    recurrence_rule = ?, status = ?, completed_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    title.strip() if title is not None else existing["title"],
                    notes.strip() if notes is not None else existing["notes"],
                    new_due,
                    tz,
                    priority if priority in {"low", "normal", "high", "urgent"} else existing["priority"],
                    recurrence_rule if recurrence_rule is not None else existing["recurrence_rule"],
                    new_status,
                    completed_at,
                    now,
                    task_id,
                ),
            )
        return self.get_task(task_id)

    def complete_task(self, task_id: str) -> dict[str, Any]:
        existing = self.get_task(task_id)
        if existing is None:
            raise KeyError(f"Unknown daily task '{task_id}'")
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE daily_tasks SET status = 'completed', completed_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (now, now, task_id),
            )
        completed = self.get_task(task_id)
        next_task: dict[str, Any] | None = None
        if existing.get("recurrence_rule"):
            base_due = existing.get("due_at") or now
            next_due = compute_next_recurrence(
                base_due, str(existing["recurrence_rule"]), tz_name=existing["timezone"]
            )
            if next_due:
                next_task = self.create_task(
                    title=existing["title"],
                    notes=existing["notes"],
                    due_at=next_due,
                    tz_name=existing["timezone"],
                    priority=existing["priority"],
                    recurrence_rule=existing["recurrence_rule"],
                )
        return {"completed": completed, "next_recurrence": next_task}

    def delete_task(self, task_id: str) -> bool:
        with self._store.lock, self._store.connection:
            cur = self._store.connection.execute("DELETE FROM daily_tasks WHERE id = ?", (task_id,))
            self._store.connection.execute("DELETE FROM daily_reminders WHERE task_id = ?", (task_id,))
            return cur.rowcount > 0

    def list_tasks(
        self,
        *,
        status: str | None = None,
        include_completed: bool = True,
        overdue_only: bool = False,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM daily_tasks"
        params: list[Any] = []
        clauses: list[str] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        elif not include_completed:
            clauses.append("status != 'completed'")
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY COALESCE(due_at, '9999') ASC, created_at DESC"
        with self._store.lock:
            rows = self._store.connection.execute(query, params).fetchall()
        items = [self._serialize_task(dict(r)) for r in rows]
        if overdue_only:
            items = [i for i in items if i["overdue"]]
        return items

    @staticmethod
    def _serialize_task(row: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        overdue = False
        if row.get("due_at") and row.get("status") != "completed":
            try:
                overdue = parse_datetime_to_utc(row["due_at"]) < now
            except Exception:
                overdue = False
        row["overdue"] = overdue
        return row

    # --- Reminders ---

    def create_reminder(
        self,
        *,
        title: str,
        remind_at: str | None = None,
        tz_name: str | None = None,
        task_id: str | None = None,
        recurrence_rule: str | None = None,
        max_attempts: int | None = None,
    ) -> dict[str, Any]:
        tz, _ = resolve_zoneinfo(tz_name, self.default_timezone)
        remind_utc = parse_datetime_to_utc(remind_at, tz_name=tz, default_offset_hours=24).isoformat()
        rem_id = f"rem-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        attempts_cap = max(1, int(max_attempts or self._default_max_attempts))
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO daily_reminders (
                    id, task_id, title, remind_at_utc, timezone, recurrence_rule,
                    status, fired_at, last_error, attempt_count, max_attempts,
                    next_attempt_at_utc, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, 0, ?, ?, ?, ?)
                """,
                (rem_id, task_id, title.strip(), remind_utc, tz, recurrence_rule, attempts_cap, remind_utc, now, now),
            )
        return self.get_reminder(rem_id) or {}

    def get_reminder(self, reminder_id: str) -> dict[str, Any] | None:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM daily_reminders WHERE id = ?", (reminder_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_reminders(self, *, status: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM daily_reminders"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY remind_at_utc ASC"
        with self._store.lock:
            rows = self._store.connection.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def recover_stale_claims(
        self,
        *,
        now_utc: datetime | None = None,
        audit: Any | None = None,
    ) -> int:
        """Recover reminders left in 'processing' whose worker lease expired (e.g., crash/restart)."""
        current = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = current.isoformat()
        audit_mgr = audit or self._audit
        recovered: list[tuple[str, str, str, int, int]] = []
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            rows = self._store.connection.execute(
                """
                SELECT * FROM daily_reminders
                WHERE status = 'processing'
                  AND claim_expires_at_utc IS NOT NULL
                  AND claim_expires_at_utc <= ?
                """,
                (now_iso,),
            ).fetchall()
            for row in rows:
                rem = dict(row)
                attempts = int(rem.get("attempt_count") or 0)
                max_attempts = max(1, int(rem.get("max_attempts") or self._default_max_attempts))
                next_status = "failed" if attempts >= max_attempts else "retry_wait"
                err = (
                    "claim_lease_expired_max_attempts"
                    if next_status == "failed"
                    else "recovered_from_stale_worker_claim"
                )
                cur = self._store.connection.execute(
                    """
                    UPDATE daily_reminders
                    SET status = ?,
                        claimed_by = NULL,
                        claimed_at_utc = NULL,
                        claim_expires_at_utc = NULL,
                        next_attempt_at_utc = CASE WHEN ? = 'retry_wait' THEN ? ELSE next_attempt_at_utc END,
                        last_error = ?,
                        updated_at = ?
                    WHERE id = ? AND status = 'processing'
                    """,
                    (next_status, next_status, now_iso, err, now_iso, rem["id"]),
                )
                if cur.rowcount == 1:
                    trace_id = str(rem.get("last_trace_id") or f"trace-rem-{uuid.uuid4().hex[:12]}")
                    recovered.append((rem["id"], next_status, trace_id, attempts, max_attempts))

        for rem_id, next_status, trace_id, attempts, max_attempts in recovered:
            logger.warning(
                "Recovered stale daily reminder claim",
                extra={
                    "reminder_id": rem_id,
                    "new_status": next_status,
                    "trace_id": trace_id,
                    "attempt": attempts,
                    "max_attempts": max_attempts,
                },
            )
            if audit_mgr is not None:
                audit_mgr.record(
                    trace_id=trace_id,
                    actor_id="daily-worker",
                    event_type="REMINDER_CLAIM_RECOVERED",
                    decision=next_status.upper(),
                    details={
                        "reminder_id": rem_id,
                        "attempt_count": attempts,
                        "max_attempts": max_attempts,
                    },
                )
        return len(recovered)

    def poll_due_reminders(
        self,
        *,
        now_utc: datetime | None = None,
        worker_id: str = "manual-poll",
        claim_lease_sec: float | None = None,
        on_fire: Callable[[dict[str, Any]], None] | None = None,
        audit: Any | None = None,
    ) -> list[dict[str, Any]]:
        """Atomically claim and fire due reminders without duplicate delivery across workers or restarts."""
        current = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = current.isoformat()
        lease_sec = float(claim_lease_sec if claim_lease_sec is not None else self._claim_lease_sec)
        lease_expires = (current + timedelta(seconds=lease_sec)).isoformat()
        audit_mgr = audit or self._audit

        claimed: list[dict[str, Any]] = []
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            rows = self._store.connection.execute(
                """
                SELECT * FROM daily_reminders
                WHERE (status = 'pending' AND remind_at_utc <= ?)
                   OR (status = 'retry_wait' AND COALESCE(next_attempt_at_utc, remind_at_utc) <= ?)
                ORDER BY remind_at_utc ASC
                """,
                (now_iso, now_iso),
            ).fetchall()
            for row in rows:
                rem = dict(row)
                trace_id = f"trace-rem-{uuid.uuid4().hex[:12]}"
                cur = self._store.connection.execute(
                    """
                    UPDATE daily_reminders
                    SET status = 'processing',
                        claimed_by = ?,
                        claimed_at_utc = ?,
                        claim_expires_at_utc = ?,
                        attempt_count = COALESCE(attempt_count, 0) + 1,
                        last_trace_id = ?,
                        updated_at = ?
                    WHERE id = ? AND status IN ('pending', 'retry_wait')
                    """,
                    (worker_id, now_iso, lease_expires, trace_id, now_iso, rem["id"]),
                )
                if cur.rowcount == 0:
                    continue
                rem["status"] = "processing"
                rem["claimed_by"] = worker_id
                rem["claimed_at_utc"] = now_iso
                rem["claim_expires_at_utc"] = lease_expires
                rem["attempt_count"] = int(rem.get("attempt_count") or 0) + 1
                rem["last_trace_id"] = trace_id
                claimed.append(rem)

        fired: list[dict[str, Any]] = []
        for rem in claimed:
            trace_id = str(rem["last_trace_id"])
            attempts = int(rem["attempt_count"])
            max_attempts = max(1, int(rem.get("max_attempts") or self._default_max_attempts))
            try:
                if on_fire is not None:
                    on_fire(rem)

                finish_iso = datetime.now(timezone.utc).isoformat()
                next_id: str | None = None
                next_iso: str | None = None
                with self._store.lock, self._store.connection:
                    self._store.connection.execute("BEGIN IMMEDIATE")
                    cur = self._store.connection.execute(
                        """
                        UPDATE daily_reminders
                        SET status = 'fired',
                            fired_at = ?,
                            last_error = NULL,
                            claimed_by = NULL,
                            claimed_at_utc = NULL,
                            claim_expires_at_utc = NULL,
                            updated_at = ?
                        WHERE id = ? AND status = 'processing' AND claimed_by = ?
                        """,
                        (finish_iso, finish_iso, rem["id"], worker_id),
                    )
                    if cur.rowcount == 0:
                        continue
                    if rem.get("recurrence_rule"):
                        next_iso = compute_next_recurrence(
                            rem["remind_at_utc"], str(rem["recurrence_rule"]), tz_name=rem["timezone"]
                        )
                        if next_iso:
                            next_id = f"rem-{uuid.uuid4().hex[:10]}"
                            self._store.connection.execute(
                                """
                                INSERT INTO daily_reminders (
                                    id, task_id, title, remind_at_utc, timezone, recurrence_rule,
                                    status, fired_at, last_error, attempt_count, max_attempts,
                                    next_attempt_at_utc, created_at, updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, 0, ?, ?, ?, ?)
                                """,
                                (
                                    next_id,
                                    rem["task_id"],
                                    rem["title"],
                                    next_iso,
                                    rem["timezone"],
                                    rem["recurrence_rule"],
                                    max_attempts,
                                    next_iso,
                                    finish_iso,
                                    finish_iso,
                                ),
                            )
                    updated_row = self._store.connection.execute(
                        "SELECT * FROM daily_reminders WHERE id = ?", (rem["id"],)
                    ).fetchone()
                fired_rem = dict(updated_row) if updated_row is not None else {**rem, "status": "fired", "fired_at": finish_iso}
                fired.append(fired_rem)
                logger.info(
                    "Daily reminder fired",
                    extra={
                        "reminder_id": rem["id"],
                        "worker_id": worker_id,
                        "trace_id": trace_id,
                        "attempt": attempts,
                        "next_recurrence_id": next_id,
                    },
                )
                if audit_mgr is not None:
                    audit_mgr.record(
                        trace_id=trace_id,
                        task_id=rem.get("task_id"),
                        actor_id=worker_id,
                        event_type="REMINDER_FIRED",
                        decision="FIRED",
                        details={
                            "reminder_id": rem["id"],
                            "title": rem["title"],
                            "timezone": rem["timezone"],
                            "attempt_count": attempts,
                            "next_recurrence_id": next_id,
                            "next_recurrence_utc": next_iso,
                        },
                    )
            except Exception as exc:
                fail_now = datetime.now(timezone.utc)
                fail_iso = fail_now.isoformat()
                err_msg = f"{type(exc).__name__}: {exc}"[:500]
                if attempts < max_attempts:
                    delay = min(
                        self._retry_max_backoff_sec,
                        self._retry_base_backoff_sec * (2 ** max(0, attempts - 1)),
                    )
                    next_status = "retry_wait"
                    next_try_iso = (fail_now + timedelta(seconds=delay)).isoformat()
                else:
                    next_status = "failed"
                    next_try_iso = None
                with self._store.lock, self._store.connection:
                    self._store.connection.execute("BEGIN IMMEDIATE")
                    self._store.connection.execute(
                        """
                        UPDATE daily_reminders
                        SET status = ?,
                            last_error = ?,
                            next_attempt_at_utc = ?,
                            claimed_by = NULL,
                            claimed_at_utc = NULL,
                            claim_expires_at_utc = NULL,
                            updated_at = ?
                        WHERE id = ? AND status = 'processing' AND claimed_by = ?
                        """,
                        (next_status, err_msg, next_try_iso, fail_iso, rem["id"], worker_id),
                    )
                logger.error(
                    "Daily reminder execution failed",
                    extra={
                        "reminder_id": rem["id"],
                        "worker_id": worker_id,
                        "trace_id": trace_id,
                        "attempt": attempts,
                        "max_attempts": max_attempts,
                        "next_status": next_status,
                        "error": err_msg,
                    },
                )
                if audit_mgr is not None:
                    audit_mgr.record(
                        trace_id=trace_id,
                        task_id=rem.get("task_id"),
                        actor_id=worker_id,
                        event_type="REMINDER_FIRE_FAILED",
                        decision=next_status.upper(),
                        details={
                            "reminder_id": rem["id"],
                            "error": err_msg,
                            "attempt_count": attempts,
                            "max_attempts": max_attempts,
                            "next_attempt_at_utc": next_try_iso,
                        },
                    )
        return fired

    # --- Calendar Events ---

    def schedule_event(
        self,
        *,
        title: str,
        start_at: str,
        end_at: str | None = None,
        tz_name: str | None = None,
        location: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        tz, _ = resolve_zoneinfo(tz_name, self.default_timezone)
        start_dt = parse_datetime_to_utc(start_at, tz_name=tz, default_offset_hours=2)
        end_dt = (
            parse_datetime_to_utc(end_at, tz_name=tz)
            if end_at
            else start_dt + timedelta(hours=1)
        )
        if end_dt <= start_dt:
            end_dt = start_dt + timedelta(hours=1)
        ev_id = f"evt-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO daily_events (
                    id, title, start_at_utc, end_at_utc, timezone, location, notes, calendar_source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'local', ?)
                """,
                (ev_id, title.strip(), start_dt.isoformat(), end_dt.isoformat(), tz, location.strip(), notes.strip(), now),
            )
            row = self._store.connection.execute(
                "SELECT * FROM daily_events WHERE id = ?", (ev_id,)
            ).fetchone()
        return dict(row) if row else {}

    def list_events(self, *, days_ahead: int | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM daily_events"
        params: list[Any] = []
        if days_ahead is not None:
            now = datetime.now(timezone.utc)
            end = now + timedelta(days=days_ahead)
            query += " WHERE end_at_utc >= ? AND start_at_utc <= ?"
            params = [now.isoformat(), end.isoformat()]
        query += " ORDER BY start_at_utc ASC"
        with self._store.lock:
            rows = self._store.connection.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    # --- Briefings & Summaries ---

    def generate_daily_briefing(
        self,
        *,
        tz_name: str | None = None,
        email_summary: dict[str, Any] | None = None,
        messaging_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        due_fired = self.poll_due_reminders()
        tasks = self.list_tasks(include_completed=False)
        overdue = [t for t in tasks if t["overdue"]]
        high_priority = [t for t in tasks if t["priority"] in {"high", "urgent"} and not t["overdue"]]
        pending_reminders = self.list_reminders(status="pending")
        upcoming_events = self.list_events(days_ahead=1)
        return {
            "generated_at": utc_now_iso(),
            "timezone": resolve_zoneinfo(tz_name, self.default_timezone)[0],
            "overdue_tasks": overdue,
            "priority_tasks": high_priority,
            "open_tasks_count": len(tasks),
            "newly_fired_reminders": due_fired,
            "upcoming_reminders": pending_reminders[:10],
            "today_events": upcoming_events,
            "email_highlights": email_summary,
            "messaging_highlights": messaging_summary,
        }

    def generate_weekly_summary(self, *, tz_name: str | None = None) -> dict[str, Any]:
        all_tasks = self.list_tasks(include_completed=True)
        now = datetime.now(timezone.utc)
        week_ago = now - timedelta(days=7)
        completed_week = [
            t for t in all_tasks
            if t["status"] == "completed" and t.get("completed_at") and parse_datetime_to_utc(t["completed_at"]) >= week_ago
        ]
        pending_tasks = [t for t in all_tasks if t["status"] != "completed"]
        overdue = [t for t in pending_tasks if t["overdue"]]
        upcoming_events = self.list_events(days_ahead=7)
        return {
            "generated_at": utc_now_iso(),
            "timezone": resolve_zoneinfo(tz_name, self.default_timezone)[0],
            "completed_last_7_days": len(completed_week),
            "open_tasks_count": len(pending_tasks),
            "overdue_count": len(overdue),
            "upcoming_7_days_events": upcoming_events,
            "overdue_tasks": overdue,
        }

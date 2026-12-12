"""Audit manager wrapping SQLite persistence with automatic secret redaction."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from uuid import uuid4

from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.schemas.tasks import AuditEventRecord
from personal_ai.security.redaction import redact_data


class AuditManager:
    """Records security and operational events without leaking secrets."""

    def __init__(self, store: SQLiteStore, *, secret_values: Iterable[str] = ()) -> None:
        self._store = store
        self._secrets = tuple(s for s in secret_values if isinstance(s, str) and len(s) >= 4)

    def record(
        self,
        *,
        trace_id: str,
        actor_id: str,
        event_type: str,
        task_id: str | None = None,
        decision: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEventRecord:
        event = AuditEventRecord(
            id=f"evt-{uuid4().hex[:16]}",
            trace_id=trace_id,
            task_id=task_id,
            actor_id=actor_id,
            event_type=event_type,
            decision=decision,
            details=redact_data(details or {}, extra_secrets=self._secrets),
        )
        self._store.append_audit_event(event)
        return event

    def list_events(
        self, *, task_id: str | None = None, trace_id: str | None = None, limit: int = 100
    ) -> list[AuditEventRecord]:
        return self._store.list_audit_events(task_id=task_id, trace_id=trace_id, limit=limit)

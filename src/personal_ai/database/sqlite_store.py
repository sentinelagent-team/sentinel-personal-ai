"""Versioned SQLite persistence layer for tasks, steps, approvals, audit, receipts, and notes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterable
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock, local
from typing import Any

from personal_ai.schemas.agents import AgentManifest, AgentStatus
from personal_ai.schemas.security import utc_now_iso
from personal_ai.schemas.tasks import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEventRecord,
    ExecutionPlan,
    StepStatus,
    TaskRecord,
    TaskStatus,
    TaskStepRecord,
)
from personal_ai.security.redaction import redact_data

_MIGRATIONS: list[tuple[str, str]] = [
    (
        "001_initial_schema",
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            command_text TEXT NOT NULL,
            status TEXT NOT NULL,
            selected_agent_id TEXT NOT NULL,
            plan_json TEXT,
            summary TEXT,
            error_message TEXT,
            trace_id TEXT NOT NULL,
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_tasks_created_at ON tasks(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);

        CREATE TABLE IF NOT EXISTS task_steps (
            id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            step_index INTEGER NOT NULL,
            title TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            operation TEXT NOT NULL DEFAULT 'execute',
            target_resource TEXT,
            arguments_json TEXT NOT NULL,
            requires_approval INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            output_json TEXT,
            verification_json TEXT,
            error_message TEXT,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_steps_task_id ON task_steps(task_id, step_index);

        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            step_id TEXT,
            action_type TEXT NOT NULL,
            summary TEXT NOT NULL,
            preview_text TEXT NOT NULL,
            canonical_digest TEXT NOT NULL,
            requested_by_agent TEXT NOT NULL,
            status TEXT NOT NULL,
            decision_by TEXT,
            decision_reason TEXT,
            invalidated_reason TEXT,
            created_at TEXT NOT NULL,
            decided_at TEXT,
            expires_at TEXT,
            FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_approvals_task_id ON approvals(task_id);
        CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);

        CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            task_id TEXT,
            actor_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            decision TEXT,
            details_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_task_id ON audit_events(task_id);

        CREATE TABLE IF NOT EXISTS execution_receipts (
            idempotency_key TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            step_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            canonical_digest TEXT NOT NULL,
            grant_id TEXT,
            status TEXT NOT NULL,
            receipt_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS agent_manifests (
            logical_id TEXT PRIMARY KEY,
            runtime_id TEXT NOT NULL,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            version TEXT NOT NULL,
            implemented INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            capabilities_json TEXT NOT NULL,
            permitted_tools_json TEXT NOT NULL,
            allowed_peers_json TEXT NOT NULL,
            notes TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS knowledge_notes (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_ref TEXT,
            approved INTEGER NOT NULL DEFAULT 1,
            tags_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """,
    ),
    (
        "002_pending_outcomes",
        """
        CREATE TABLE IF NOT EXISTS pending_outcomes (
            event_id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            step_id TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT
        );
        """,
    ),
    (
        "003_full_platform_tables",
        """
        CREATE TABLE IF NOT EXISTS operators (
            id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            timezone TEXT NOT NULL DEFAULT 'UTC',
            preferences_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS agent_configs (
            agent_id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 1,
            config_json TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS provider_connections (
            connection_id TEXT PRIMARY KEY,
            provider_type TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            account_label TEXT NOT NULL,
            status TEXT NOT NULL,
            authenticated INTEGER NOT NULL DEFAULT 0,
            scopes_json TEXT NOT NULL DEFAULT '[]',
            secret_ref TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            connected_at TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS email_messages (
            id TEXT PRIMARY KEY,
            connection_id TEXT NOT NULL,
            external_id TEXT NOT NULL,
            thread_id TEXT,
            sender TEXT NOT NULL,
            recipients_json TEXT NOT NULL,
            subject TEXT NOT NULL,
            snippet TEXT NOT NULL,
            body_text TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'general',
            labels_json TEXT NOT NULL DEFAULT '[]',
            attachments_json TEXT NOT NULL DEFAULT '[]',
            received_at TEXT NOT NULL,
            is_unread INTEGER NOT NULL DEFAULT 1,
            is_important INTEGER NOT NULL DEFAULT 0,
            needs_reply INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS email_drafts (
            id TEXT PRIMARY KEY,
            connection_id TEXT NOT NULL,
            to_json TEXT NOT NULL,
            cc_json TEXT NOT NULL DEFAULT '[]',
            subject TEXT NOT NULL,
            body_text TEXT NOT NULL,
            attachments_json TEXT NOT NULL DEFAULT '[]',
            reply_to_id TEXT,
            status TEXT NOT NULL DEFAULT 'draft',
            approval_id TEXT,
            external_message_id TEXT,
            sent_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messaging_conversations (
            conversation_id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            external_chat_id TEXT NOT NULL,
            title TEXT NOT NULL,
            last_message_at TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS messaging_messages (
            id TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            direction TEXT NOT NULL,
            sender TEXT NOT NULL,
            body_text TEXT NOT NULL,
            status TEXT NOT NULL,
            external_message_id TEXT,
            idempotency_key TEXT UNIQUE,
            scheduled_for TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS daily_tasks (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            due_at TEXT,
            timezone TEXT NOT NULL DEFAULT 'UTC',
            priority TEXT NOT NULL DEFAULT 'normal',
            recurrence_rule TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            completed_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS daily_reminders (
            id TEXT PRIMARY KEY,
            task_id TEXT,
            title TEXT NOT NULL,
            remind_at_utc TEXT NOT NULL,
            timezone TEXT NOT NULL DEFAULT 'UTC',
            recurrence_rule TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            fired_at TEXT,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_daily_reminders_due ON daily_reminders(status, remind_at_utc);

        CREATE TABLE IF NOT EXISTS daily_events (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            start_at_utc TEXT NOT NULL,
            end_at_utc TEXT NOT NULL,
            timezone TEXT NOT NULL DEFAULT 'UTC',
            location TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            calendar_source TEXT NOT NULL DEFAULT 'local',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS knowledge_documents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            collection TEXT NOT NULL DEFAULT 'general',
            source_path TEXT,
            file_type TEXT NOT NULL,
            content_hash TEXT NOT NULL UNIQUE,
            content_text TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            tags_json TEXT NOT NULL DEFAULT '[]',
            chunk_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS knowledge_chunks (
            id TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            page_or_section TEXT NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY (doc_id) REFERENCES knowledge_documents(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_doc ON knowledge_chunks(doc_id, chunk_index);

        CREATE TABLE IF NOT EXISTS voice_interactions (
            id TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            input_transcript TEXT NOT NULL,
            response_text TEXT NOT NULL,
            stt_provider TEXT NOT NULL,
            tts_provider TEXT NOT NULL,
            task_id TEXT,
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        "004_step_agent_id",
        """
        ALTER TABLE task_steps ADD COLUMN agent_id TEXT;
        ALTER TABLE task_steps ADD COLUMN depends_on_json TEXT NOT NULL DEFAULT '[]';
        """,
    ),
    (
        "005_approval_proofs",
        """
        ALTER TABLE approvals ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}';
        """,
    ),
    (
        "006_background_scheduling",
        """
        ALTER TABLE daily_reminders ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE daily_reminders ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 3;
        ALTER TABLE daily_reminders ADD COLUMN next_attempt_at_utc TEXT;
        ALTER TABLE daily_reminders ADD COLUMN claimed_by TEXT;
        ALTER TABLE daily_reminders ADD COLUMN claimed_at_utc TEXT;
        ALTER TABLE daily_reminders ADD COLUMN claim_expires_at_utc TEXT;
        ALTER TABLE daily_reminders ADD COLUMN last_trace_id TEXT;

        CREATE INDEX IF NOT EXISTS idx_daily_reminders_claims
            ON daily_reminders(status, next_attempt_at_utc, claim_expires_at_utc);

        CREATE TABLE IF NOT EXISTS scheduled_messages (
            id TEXT PRIMARY KEY,
            trace_id TEXT NOT NULL,
            conversation_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            body_text TEXT NOT NULL,
            scheduled_for_utc TEXT NOT NULL,
            timezone TEXT NOT NULL DEFAULT 'UTC',
            idempotency_key TEXT NOT NULL UNIQUE,
            source_task_id TEXT,
            dispatch_task_id TEXT,
            approval_id TEXT,
            approved_digest TEXT,
            status TEXT NOT NULL,
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            next_attempt_at_utc TEXT,
            claimed_by TEXT,
            claimed_at_utc TEXT,
            claim_expires_at_utc TEXT,
            retry_after_seconds REAL,
            last_error TEXT,
            external_message_id TEXT,
            sent_at_utc TEXT,
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_scheduled_messages_due
            ON scheduled_messages(status, scheduled_for_utc, next_attempt_at_utc);
        CREATE INDEX IF NOT EXISTS idx_scheduled_messages_claims
            ON scheduled_messages(status, claim_expires_at_utc);
        CREATE INDEX IF NOT EXISTS idx_scheduled_messages_dispatch_task
            ON scheduled_messages(dispatch_task_id, approval_id);

        CREATE TABLE IF NOT EXISTS background_worker_state (
            worker_name TEXT PRIMARY KEY,
            worker_id TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT,
            last_tick_at TEXT,
            last_success_at TEXT,
            last_error TEXT,
            last_error_at TEXT,
            reminders_fired_total INTEGER NOT NULL DEFAULT 0,
            reminders_failed_total INTEGER NOT NULL DEFAULT 0,
            messages_sent_total INTEGER NOT NULL DEFAULT 0,
            messages_retried_total INTEGER NOT NULL DEFAULT 0,
            messages_reauth_required_total INTEGER NOT NULL DEFAULT 0,
            messages_failed_total INTEGER NOT NULL DEFAULT 0,
            recovered_claims_total INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        """,
    ),
    (
        "007_scheduled_message_retry_grant",
        """
        ALTER TABLE scheduled_messages ADD COLUMN authorized_grant_id TEXT;
        """,
    ),
    (
        "008_telegram_mobile_command_centre",
        """
        CREATE TABLE IF NOT EXISTS telegram_processed_updates (
            update_id INTEGER PRIMARY KEY,
            user_id INTEGER,
            chat_id INTEGER,
            update_type TEXT NOT NULL,
            command_summary TEXT,
            status TEXT NOT NULL,
            processed_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tg_updates_processed_at
            ON telegram_processed_updates(processed_at DESC);

        CREATE TABLE IF NOT EXISTS telegram_approval_sessions (
            id TEXT PRIMARY KEY,
            approval_id TEXT NOT NULL,
            task_id TEXT NOT NULL,
            step_id TEXT,
            trace_id TEXT NOT NULL,
            canonical_digest TEXT NOT NULL,
            telegram_user_id INTEGER NOT NULL,
            telegram_chat_id INTEGER NOT NULL,
            stage TEXT NOT NULL,
            review_token TEXT NOT NULL UNIQUE,
            confirm_token TEXT UNIQUE,
            stage1_update_id INTEGER,
            stage2_update_id INTEGER,
            message_id INTEGER,
            callback_expires_at TEXT NOT NULL,
            approval_expires_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tg_apr_sessions_approval
            ON telegram_approval_sessions(approval_id, stage);
        CREATE INDEX IF NOT EXISTS idx_tg_apr_sessions_updated
            ON telegram_approval_sessions(updated_at DESC);

        CREATE TABLE IF NOT EXISTS telegram_notifications (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            chat_id INTEGER NOT NULL,
            task_id TEXT,
            approval_id TEXT,
            trace_id TEXT,
            message_text TEXT NOT NULL,
            reply_markup_json TEXT,
            dedup_key TEXT UNIQUE,
            status TEXT NOT NULL,
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            next_attempt_at_utc TEXT NOT NULL,
            telegram_message_id INTEGER,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tg_notifications_due
            ON telegram_notifications(status, next_attempt_at_utc);

        CREATE TABLE IF NOT EXISTS telegram_bot_state (
            bot_name TEXT PRIMARY KEY,
            bot_username TEXT,
            status TEXT NOT NULL,
            polling_enabled INTEGER NOT NULL DEFAULT 0,
            last_update_id INTEGER NOT NULL DEFAULT 0,
            last_poll_at TEXT,
            last_success_at TEXT,
            last_error TEXT,
            last_error_at TEXT,
            updates_processed_total INTEGER NOT NULL DEFAULT 0,
            unauthorized_attempts_total INTEGER NOT NULL DEFAULT 0,
            notifications_sent_total INTEGER NOT NULL DEFAULT 0,
            notifications_failed_total INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS telegram_user_sessions (
            user_id INTEGER PRIMARY KEY,
            selected_agent_id TEXT,
            last_task_id TEXT,
            last_command_at TEXT,
            updated_at TEXT NOT NULL
        );
        """,
    ),
]


class SQLiteStore:
    """Thread-safe SQLite store with schema migrations and secret-redacting audit logs."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        secret_values: Iterable[str] = (),
    ) -> None:
        self._raw_path = str(db_path)
        self._secrets = tuple(s for s in secret_values if isinstance(s, str) and len(s) >= 4)
        self._lock = RLock()
        self._memory_execution_lock = RLock()
        self._guard_state = local()
        self.fts5_enabled = False

        if self._raw_path != ":memory:":
            Path(self._raw_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(self._raw_path, timeout=10.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 5000;")
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if self._raw_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute("PRAGMA synchronous = FULL;")
            self._apply_migrations()
            self._ensure_fts5()

    @staticmethod
    def _split_sql_statements(sql: str) -> list[str]:
        return [stmt.strip() for stmt in sql.split(";") if stmt.strip()]

    @staticmethod
    def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
            raise ValueError(f"Invalid SQLite identifier: {table!r}")
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return any(str(row["name"]).lower() == column.lower() for row in rows)

    def update_secrets(self, secret_values: Iterable[str]) -> None:
        with self._lock:
            self._secrets = tuple(s for s in secret_values if isinstance(s, str) and len(s) >= 4)

    def _apply_migrations(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
            """
        )
        if self._conn.in_transaction:
            self._conn.commit()
        applied = {
            row["version"]
            for row in self._conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        alter_col_re = re.compile(
            r"^ALTER\s+TABLE\s+([A-Za-z_][A-Za-z0-9_]*)\s+ADD\s+COLUMN\s+([A-Za-z_][A-Za-z0-9_]*)\b",
            re.IGNORECASE,
        )
        for version, sql in _MIGRATIONS:
            if version in applied:
                continue
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in self._split_sql_statements(sql):
                    match = alter_col_re.match(stmt)
                    if match:
                        table_name, col_name = match.group(1), match.group(2)
                        if self._column_exists(self._conn, table_name, col_name):
                            continue
                    self._conn.execute(stmt)
                self._conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, utc_now_iso()),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def _ensure_fts5(self) -> None:
        try:
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_notes_fts
                USING fts5(id UNINDEXED, title, content)
                """
            )
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts
                USING fts5(chunk_id UNINDEXED, doc_id UNINDEXED, title, page_or_section, content)
                """
            )
            self.fts5_enabled = True
        except sqlite3.OperationalError:
            self.fts5_enabled = False

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    @property
    def lock(self) -> RLock:
        return self._lock

    def get_agent_config(self, agent_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT enabled, config_json, updated_at FROM agent_configs WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if row is None:
                return {"agent_id": agent_id, "enabled": True, "config": {}, "updated_at": None}
            return {
                "agent_id": agent_id,
                "enabled": bool(row["enabled"]),
                "config": json.loads(row["config_json"]),
                "updated_at": row["updated_at"],
            }

    def set_agent_config(
        self, agent_id: str, *, enabled: bool, config: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        now = utc_now_iso()
        cfg = config if config is not None else self.get_agent_config(agent_id)["config"]
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO agent_configs (agent_id, enabled, config_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (agent_id, 1 if enabled else 0, json.dumps(cfg), now),
            )
        return {"agent_id": agent_id, "enabled": enabled, "config": cfg, "updated_at": now}

    def upsert_provider_connection(
        self,
        *,
        connection_id: str,
        provider_type: str,
        agent_id: str,
        account_label: str,
        status: str,
        authenticated: bool,
        scopes: list[str] | None = None,
        secret_ref: str | None = None,
        metadata: dict[str, Any] | None = None,
        connected_at: str | None = None,
    ) -> None:
        now = utc_now_iso()
        safe_meta = redact_data(metadata or {}, extra_secrets=self._secrets)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO provider_connections (
                    connection_id, provider_type, agent_id, account_label, status,
                    authenticated, scopes_json, secret_ref, metadata_json, connected_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(connection_id) DO UPDATE SET
                    provider_type = excluded.provider_type,
                    account_label = excluded.account_label,
                    status = excluded.status,
                    authenticated = excluded.authenticated,
                    scopes_json = excluded.scopes_json,
                    secret_ref = excluded.secret_ref,
                    metadata_json = excluded.metadata_json,
                    connected_at = COALESCE(excluded.connected_at, provider_connections.connected_at),
                    updated_at = excluded.updated_at
                """,
                (
                    connection_id,
                    provider_type,
                    agent_id,
                    account_label,
                    status,
                    1 if authenticated else 0,
                    json.dumps(scopes or []),
                    secret_ref,
                    json.dumps(safe_meta),
                    connected_at,
                    now,
                ),
            )

    def list_provider_connections(self, *, agent_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if agent_id:
                rows = self._conn.execute(
                    "SELECT * FROM provider_connections WHERE agent_id = ? ORDER BY updated_at DESC",
                    (agent_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM provider_connections ORDER BY agent_id, updated_at DESC"
                ).fetchall()
        return [
            {
                "connection_id": r["connection_id"],
                "provider_type": r["provider_type"],
                "agent_id": r["agent_id"],
                "account_label": r["account_label"],
                "status": r["status"],
                "authenticated": bool(r["authenticated"]),
                "scopes": json.loads(r["scopes_json"]),
                "has_secret_ref": bool(r["secret_ref"]),
                "metadata": json.loads(r["metadata_json"]),
                "connected_at": r["connected_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def delete_provider_connection(self, connection_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM provider_connections WHERE connection_id = ?", (connection_id,)
            )

    def applied_migrations(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version ASC"
            ).fetchall()
            return [row["version"] for row in rows]

    def close(self) -> None:
        with self._lock:
            if self._raw_path != ":memory:":
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except sqlite3.Error:
                    pass
            self._conn.close()

    def integrity_check(self) -> dict[str, Any]:
        """Run SQLite integrity verification and collect durable table diagnostics."""
        with self._lock:
            ic_row = self._conn.execute("PRAGMA integrity_check;").fetchone()
            ic_status = str(ic_row[0]) if ic_row else "unknown"
            jm_row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            journal_mode = str(jm_row[0]) if jm_row else "unknown"
            migrations = self.applied_migrations()
            counts = {
                table: int(self._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in (
                    "tasks",
                    "approvals",
                    "audit_events",
                    "execution_receipts",
                    "daily_reminders",
                    "scheduled_messages",
                    "pending_outcomes",
                )
            }
        ok = ic_status.lower() == "ok" and len(migrations) >= len(_MIGRATIONS)
        return {
            "ok": ok,
            "integrity_check": ic_status,
            "journal_mode": journal_mode,
            "migrations_applied": migrations,
            "row_counts": counts,
        }

    def create_backup(self, dest_path: str | Path) -> dict[str, Any]:
        """Create a consistent WAL-checkpointed SQLite backup with integrity & SHA-256 manifest."""
        dest = Path(dest_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
        manifest_path = dest.with_name(dest.name + ".manifest.json")
        manifest_tmp = manifest_path.with_name(f".{manifest_path.name}.{os.getpid()}.tmp")

        for leftover in (tmp_path, manifest_tmp):
            if leftover.exists():
                leftover.unlink()

        with self._lock:
            if self._raw_path != ":memory:":
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            if self._conn.in_transaction:
                self._conn.commit()
            dst_conn = sqlite3.connect(str(tmp_path), timeout=10.0)
            try:
                self._conn.backup(dst_conn)
                dst_conn.execute("PRAGMA journal_mode = DELETE;")
                dst_conn.commit()
                ic_row = dst_conn.execute("PRAGMA integrity_check;").fetchone()
                ic_val = str(ic_row[0]) if ic_row else "unknown"
                if ic_val.lower() != "ok":
                    raise sqlite3.DatabaseError(f"Backup failed integrity_check: {ic_val}")
                diag = {
                    "migrations_applied": [
                        str(r[0])
                        for r in dst_conn.execute(
                            "SELECT version FROM schema_migrations ORDER BY version ASC"
                        ).fetchall()
                    ],
                    "row_counts": {
                        t: int(dst_conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                        for t in (
                            "tasks",
                            "approvals",
                            "audit_events",
                            "execution_receipts",
                            "daily_reminders",
                            "scheduled_messages",
                            "pending_outcomes",
                        )
                    },
                }
            except Exception:
                dst_conn.close()
                for stale in (tmp_path, Path(f"{tmp_path}-wal"), Path(f"{tmp_path}-shm")):
                    if stale.exists():
                        stale.unlink()
                raise
            dst_conn.close()

        sha256 = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
        size_bytes = tmp_path.stat().st_size
        manifest = {
            "schema_version": "1.0",
            "created_at": utc_now_iso(),
            "backup_file": dest.name,
            "size_bytes": size_bytes,
            "sha256": sha256,
            **diag,
        }
        os.replace(tmp_path, dest)
        manifest_tmp.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        os.replace(manifest_tmp, manifest_path)
        return {"backup_path": str(dest), "manifest_path": str(manifest_path), **manifest}

    @staticmethod
    def verify_backup(
        backup_path: str | Path, *, verify_manifest: bool = True
    ) -> dict[str, Any]:
        """Validate that a SQLite backup file is complete, intact, and passes integrity_check."""
        src = Path(backup_path).resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Backup file does not exist: {src}")
        size_bytes = src.stat().st_size
        if size_bytes == 0:
            raise ValueError(f"Backup file is empty/incomplete: {src}")
        sha256 = hashlib.sha256(src.read_bytes()).hexdigest()

        manifest_path = src.with_name(src.name + ".manifest.json")
        if verify_manifest and manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if str(manifest.get("sha256") or "") != sha256:
                raise ValueError("Backup SHA-256 manifest verification failed (corrupt or tampered backup)")

        conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10.0)
        try:
            ic_row = conn.execute("PRAGMA integrity_check;").fetchone()
            ic_val = str(ic_row[0]) if ic_row else "unknown"
            if ic_val.lower() != "ok":
                raise ValueError(f"Backup integrity_check failed: {ic_val}")
            has_migrations = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).fetchone()
            if has_migrations is None:
                raise ValueError("Backup is missing required schema_migrations table")
            versions = [
                str(r[0])
                for r in conn.execute(
                    "SELECT version FROM schema_migrations ORDER BY version ASC"
                ).fetchall()
            ]
            row_counts = {
                t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                for t in ("tasks", "approvals", "audit_events", "execution_receipts")
                if conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (t,)
                ).fetchone()
                is not None
            }
        finally:
            conn.close()
        return {
            "valid": True,
            "backup_path": str(src),
            "size_bytes": size_bytes,
            "sha256": sha256,
            "migrations_applied": versions,
            "row_counts": row_counts,
        }

    @staticmethod
    def restore_from_backup(
        backup_path: str | Path,
        target_db_path: str | Path,
        *,
        preserve_existing: bool = True,
    ) -> dict[str, Any]:
        """Atomically restore a verified backup into target_db_path without clobbering on error."""
        verified = SQLiteStore.verify_backup(backup_path, verify_manifest=True)
        src = Path(backup_path).resolve()
        target = Path(target_db_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        staged = target.with_name(f".{target.name}.{os.getpid()}.restore-tmp")
        if staged.exists():
            staged.unlink()

        src_conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10.0)
        dst_conn = sqlite3.connect(str(staged), timeout=10.0)
        try:
            src_conn.backup(dst_conn)
            dst_conn.execute("PRAGMA journal_mode = DELETE;")
            dst_conn.commit()
            ic_row = dst_conn.execute("PRAGMA integrity_check;").fetchone()
            if not ic_row or str(ic_row[0]).lower() != "ok":
                raise ValueError("Restored staging database failed integrity_check")
        except Exception:
            dst_conn.close()
            src_conn.close()
            if staged.exists():
                staged.unlink()
            raise
        dst_conn.close()
        src_conn.close()

        pre_bak: Path | None = None
        if target.exists() and preserve_existing:
            pre_bak = target.with_name(target.name + ".pre-restore.bak")
            existing_conn = sqlite3.connect(str(target), timeout=10.0)
            bak_conn = sqlite3.connect(str(pre_bak), timeout=10.0)
            try:
                try:
                    existing_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except sqlite3.Error:
                    pass
                existing_conn.backup(bak_conn)
            except sqlite3.Error:
                # Existing DB may itself be corrupted: save raw file copy before overwriting
                bak_conn.close()
                existing_conn.close()
                pre_bak.write_bytes(target.read_bytes())
            else:
                bak_conn.close()
                existing_conn.close()

        for sidecar in (Path(f"{target}-wal"), Path(f"{target}-shm")):
            if sidecar.exists():
                sidecar.unlink()

        os.replace(staged, target)
        return {
            "restored": True,
            "target_db_path": str(target),
            "pre_restore_backup": str(pre_bak) if pre_bak else None,
            **verified,
        }

    # --- Agents ---

    def upsert_agent_manifest(self, manifest: AgentManifest) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO agent_manifests (
                    logical_id, runtime_id, display_name, role, version,
                    implemented, status, capabilities_json, permitted_tools_json,
                    allowed_peers_json, notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(logical_id) DO UPDATE SET
                    runtime_id = excluded.runtime_id,
                    display_name = excluded.display_name,
                    role = excluded.role,
                    version = excluded.version,
                    implemented = excluded.implemented,
                    status = excluded.status,
                    capabilities_json = excluded.capabilities_json,
                    permitted_tools_json = excluded.permitted_tools_json,
                    allowed_peers_json = excluded.allowed_peers_json,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                """,
                (
                    manifest.logical_id,
                    manifest.runtime_id,
                    manifest.display_name,
                    manifest.role,
                    manifest.version,
                    1 if manifest.implemented else 0,
                    manifest.status.value,
                    json.dumps(manifest.capabilities),
                    json.dumps(manifest.permitted_tools),
                    json.dumps(manifest.allowed_peers),
                    manifest.notes,
                    utc_now_iso(),
                ),
            )

    def list_agent_manifests(self) -> list[AgentManifest]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agent_manifests ORDER BY implemented DESC, logical_id ASC"
            ).fetchall()
        return [
            AgentManifest(
                logical_id=r["logical_id"],
                runtime_id=r["runtime_id"],
                display_name=r["display_name"],
                role=r["role"],
                version=r["version"],
                implemented=bool(r["implemented"]),
                status=AgentStatus(r["status"]),
                capabilities=json.loads(r["capabilities_json"]),
                permitted_tools=json.loads(r["permitted_tools_json"]),
                allowed_peers=json.loads(r["allowed_peers_json"]),
                notes=r["notes"],
            )
            for r in rows
        ]

    # --- Tasks & Steps ---

    def save_task(self, task: TaskRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO tasks (
                    id, command_text, status, selected_agent_id, plan_json,
                    summary, error_message, trace_id, cancel_requested,
                    created_at, updated_at, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    command_text = excluded.command_text,
                    status = excluded.status,
                    selected_agent_id = excluded.selected_agent_id,
                    plan_json = excluded.plan_json,
                    summary = excluded.summary,
                    error_message = excluded.error_message,
                    cancel_requested = excluded.cancel_requested,
                    updated_at = excluded.updated_at,
                    started_at = excluded.started_at,
                    completed_at = excluded.completed_at
                """,
                (
                    task.id,
                    task.command_text,
                    task.status.value,
                    task.selected_agent_id,
                    task.plan.model_dump_json() if task.plan else None,
                    task.summary,
                    task.error_message,
                    task.trace_id,
                    1 if task.cancel_requested else 0,
                    task.created_at,
                    task.updated_at,
                    task.started_at,
                    task.completed_at,
                ),
            )

            for step in task.steps:
                self._conn.execute(
                    """
                    INSERT INTO task_steps (
                        id, task_id, step_index, title, agent_id, tool_name, operation,
                        target_resource, arguments_json, requires_approval, depends_on_json, status,
                        output_json, verification_json, error_message, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        step_index = excluded.step_index,
                        title = excluded.title,
                        agent_id = excluded.agent_id,
                        tool_name = excluded.tool_name,
                        operation = excluded.operation,
                        target_resource = excluded.target_resource,
                        arguments_json = excluded.arguments_json,
                        requires_approval = excluded.requires_approval,
                        depends_on_json = excluded.depends_on_json,
                        status = excluded.status,
                        output_json = excluded.output_json,
                        verification_json = excluded.verification_json,
                        error_message = excluded.error_message,
                        updated_at = excluded.updated_at
                    """,
                    (
                        step.id,
                        task.id,
                        step.step_index,
                        step.title,
                        step.agent_id,
                        step.tool_name,
                        step.operation,
                        step.target_resource,
                        json.dumps(redact_data(step.arguments, extra_secrets=self._secrets)),
                        1 if step.requires_approval else 0,
                        json.dumps(step.depends_on),
                        step.status.value,
                        json.dumps(redact_data(step.output, extra_secrets=self._secrets))
                        if step.output is not None
                        else None,
                        json.dumps(step.verification) if step.verification is not None else None,
                        step.error_message,
                        step.updated_at,
                    ),
                )

    def get_task(self, task_id: str) -> TaskRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if row is None:
                return None
            step_rows = self._conn.execute(
                "SELECT * FROM task_steps WHERE task_id = ? ORDER BY step_index ASC",
                (task_id,),
            ).fetchall()
            approval_rows = self._conn.execute(
                "SELECT * FROM approvals WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()

        return self._hydrate_task(row, step_rows, approval_rows)

    @staticmethod
    def _normalize_task_status_filter(
        status: TaskStatus | str | None,
    ) -> tuple[str, tuple[Any, ...]]:
        """Build a safe parameterized WHERE clause for task status queries."""
        if status is None:
            return "", ()
        raw = status.value if isinstance(status, TaskStatus) else str(status).strip().lower()
        if not raw or raw == "all":
            return "", ()
        if raw == "pending":
            return "WHERE status IN (?, ?, ?, ?)", (
                TaskStatus.PLANNED.value,
                TaskStatus.AWAITING_APPROVAL.value,
                TaskStatus.APPROVED.value,
                TaskStatus.RUNNING.value,
            )
        try:
            normalized = TaskStatus(raw).value
        except ValueError as exc:
            raise ValueError(f"Unsupported task status filter '{status}'") from exc
        return "WHERE status = ?", (normalized,)

    def list_tasks(
        self, *, limit: int = 50, status: TaskStatus | str | None = None
    ) -> list[TaskRecord]:
        safe_limit = max(1, min(int(limit), 200))
        where_sql, params = self._normalize_task_status_filter(status)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM tasks {where_sql} ORDER BY created_at DESC LIMIT ?",
                (*params, safe_limit),
            ).fetchall()
            tasks: list[TaskRecord] = []
            for row in rows:
                tid = row["id"]
                step_rows = self._conn.execute(
                    "SELECT * FROM task_steps WHERE task_id = ? ORDER BY step_index ASC",
                    (tid,),
                ).fetchall()
                approval_rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE task_id = ? ORDER BY created_at ASC",
                    (tid,),
                ).fetchall()
                tasks.append(self._hydrate_task(row, step_rows, approval_rows))
        return tasks

    def _hydrate_task(
        self,
        row: sqlite3.Row,
        step_rows: list[sqlite3.Row],
        approval_rows: list[sqlite3.Row],
    ) -> TaskRecord:
        plan = ExecutionPlan.model_validate_json(row["plan_json"]) if row["plan_json"] else None
        steps = [
            TaskStepRecord(
                id=s["id"],
                task_id=s["task_id"],
                step_index=s["step_index"],
                title=s["title"],
                agent_id=s["agent_id"] if "agent_id" in s.keys() and s["agent_id"] else row["selected_agent_id"],
                tool_name=s["tool_name"],
                operation=s["operation"],
                target_resource=s["target_resource"],
                arguments=json.loads(s["arguments_json"]),
                requires_approval=bool(s["requires_approval"]),
                depends_on=json.loads(s["depends_on_json"]) if "depends_on_json" in s.keys() and s["depends_on_json"] else [],
                status=StepStatus(s["status"]),
                output=json.loads(s["output_json"]) if s["output_json"] else None,
                verification=json.loads(s["verification_json"])
                if s["verification_json"]
                else None,
                error_message=s["error_message"],
                updated_at=s["updated_at"],
            )
            for s in step_rows
        ]
        approvals = [self._hydrate_approval(a) for a in approval_rows]
        return TaskRecord(
            id=row["id"],
            command_text=row["command_text"],
            status=TaskStatus(row["status"]),
            selected_agent_id=row["selected_agent_id"],
            plan=plan,
            summary=row["summary"],
            error_message=row["error_message"],
            trace_id=row["trace_id"],
            cancel_requested=bool(row["cancel_requested"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            steps=steps,
            approvals=approvals,
        )

    # --- Approvals ---

    @contextmanager
    def execution_guard(self):
        """Serialize execution across threads/processes cleanly, safely allowing reentrant nested calls."""
        depth = getattr(self._guard_state, "depth", 0)
        if depth > 0:
            self._guard_state.depth = depth + 1
            try:
                yield
            finally:
                self._guard_state.depth = depth
            return

        if self._raw_path == ":memory:":
            with self._memory_execution_lock:
                self._guard_state.depth = 1
                try:
                    yield
                finally:
                    self._guard_state.depth = 0
            return

        with self._memory_execution_lock:
            guard = sqlite3.connect(self._raw_path + ".execution-lock", timeout=30)
            self._guard_state.depth = 1
            try:
                guard.execute("BEGIN IMMEDIATE")
                yield
            finally:
                self._guard_state.depth = 0
                try:
                    if guard.in_transaction:
                        guard.rollback()
                except sqlite3.Error:
                    pass
                guard.close()

    def pending_or_create(self, approval: ApprovalRequest) -> ApprovalRequest:
        with self._lock:
            if self._conn.in_transaction:
                self._conn.commit()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """SELECT * FROM approvals WHERE task_id=? AND step_id IS ?
                       AND canonical_digest=? AND status='pending'
                       AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC LIMIT 1""",
                    (approval.task_id, approval.step_id, approval.canonical_digest, utc_now_iso()),
                ).fetchone()
                if row:
                    self._conn.commit()
                    return self._hydrate_approval(row)
                self._write_approval(approval)
                self._conn.commit()
                return approval
            except Exception:
                self._conn.rollback()
                raise

    def save_approval(self, approval: ApprovalRequest) -> None:
        with self._lock, self._conn:
            self._write_approval(approval)

    def _write_approval(self, approval: ApprovalRequest) -> None:
        meta = {
            "tool_name": approval.tool_name,
            "workspace": approval.workspace,
            "destination": approval.destination,
            "runtime_id": approval.runtime_id,
            "executor_id": approval.executor_id,
            "approval_proof": approval.approval_proof,
        }
        self._conn.execute(
            """
            INSERT INTO approvals (
                id, task_id, step_id, action_type, summary, preview_text,
                canonical_digest, requested_by_agent, status, decision_by,
                decision_reason, invalidated_reason, created_at, decided_at, expires_at, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                decision_by = excluded.decision_by,
                decision_reason = excluded.decision_reason,
                invalidated_reason = excluded.invalidated_reason,
                decided_at = excluded.decided_at,
                expires_at = excluded.expires_at,
                canonical_digest = excluded.canonical_digest,
                preview_text = excluded.preview_text,
                summary = excluded.summary,
                metadata_json = excluded.metadata_json
            """,
            (
                approval.id,
                approval.task_id,
                approval.step_id,
                approval.action_type,
                approval.summary,
                approval.preview_text,
                approval.canonical_digest,
                approval.requested_by_agent,
                approval.status.value,
                approval.decision_by,
                approval.decision_reason,
                approval.invalidated_reason,
                approval.created_at,
                approval.decided_at,
                approval.expires_at,
                json.dumps(meta, default=str),
            ),
        )

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            return self._hydrate_approval(row) if row is not None else None

    def list_approvals(self, *, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC",
                    (status.value,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC"
                ).fetchall()
            return [self._hydrate_approval(r) for r in rows]

    def _hydrate_approval(self, row: sqlite3.Row) -> ApprovalRequest:
        meta: dict[str, Any] = {}
        if "metadata_json" in row.keys() and row["metadata_json"]:
            meta = json.loads(row["metadata_json"])
        return ApprovalRequest(
            id=row["id"],
            task_id=row["task_id"],
            step_id=row["step_id"],
            action_type=row["action_type"],
            summary=row["summary"],
            preview_text=row["preview_text"],
            canonical_digest=row["canonical_digest"],
            requested_by_agent=row["requested_by_agent"],
            tool_name=meta.get("tool_name"),
            workspace=meta.get("workspace"),
            destination=meta.get("destination"),
            runtime_id=meta.get("runtime_id"),
            executor_id=meta.get("executor_id") or "runtime-executor",
            approval_proof=meta.get("approval_proof"),
            status=ApprovalStatus(row["status"]),
            decision_by=row["decision_by"],
            decision_reason=row["decision_reason"],
            invalidated_reason=row["invalidated_reason"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
            expires_at=row["expires_at"],
        )

    # --- Audit ---

    def append_audit_event(self, event: AuditEventRecord) -> None:
        safe_details = redact_data(event.details, extra_secrets=self._secrets)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    id, timestamp, trace_id, task_id, actor_id,
                    event_type, decision, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.timestamp,
                    event.trace_id,
                    event.task_id,
                    event.actor_id,
                    event.event_type,
                    event.decision,
                    json.dumps(safe_details, default=str),
                ),
            )

    def list_audit_events(
        self, *, task_id: str | None = None, trace_id: str | None = None, limit: int = 100
    ) -> list[AuditEventRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if trace_id is not None:
            clauses.append("trace_id = ?")
            params.append(trace_id)
        sql = "SELECT * FROM audit_events"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [
            AuditEventRecord(
                id=r["id"],
                timestamp=r["timestamp"],
                trace_id=r["trace_id"],
                task_id=r["task_id"],
                actor_id=r["actor_id"],
                event_type=r["event_type"],
                decision=r["decision"],
                details=json.loads(r["details_json"]),
            )
            for r in rows
        ]

    def audit_stats(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt, MIN(timestamp) AS oldest, MAX(timestamp) AS newest FROM audit_events"
            ).fetchone()
        return {
            "count": int(row["cnt"]) if row else 0,
            "oldest_timestamp": row["oldest"] if row else None,
            "newest_timestamp": row["newest"] if row else None,
        }

    def prune_audit_events(self, *, keep_days: int = 90, keep_latest: int = 1000) -> dict[str, Any]:
        """Prune only old audit rows beyond both age and minimum retained-count floors."""
        if keep_days < 1 or keep_latest < 0:
            raise ValueError("keep_days must be >= 1 and keep_latest >= 0")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(keep_days))).isoformat()
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                DELETE FROM audit_events
                WHERE timestamp < ?
                  AND id NOT IN (
                      SELECT id FROM audit_events ORDER BY timestamp DESC LIMIT ?
                  )
                """,
                (cutoff, int(keep_latest)),
            )
        return {"deleted": cur.rowcount, "cutoff_utc": cutoff, "keep_latest": int(keep_latest)}

    # --- Execution receipts (idempotency) ---

    def get_receipt(self, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM execution_receipts WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if row is None:
                return None
            return {
                "idempotency_key": row["idempotency_key"],
                "task_id": row["task_id"],
                "step_id": row["step_id"],
                "tool_name": row["tool_name"],
                "canonical_digest": row["canonical_digest"],
                "grant_id": row["grant_id"],
                "status": row["status"],
                "receipt": json.loads(row["receipt_json"]),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }

    def save_receipt(
        self,
        *,
        idempotency_key: str,
        task_id: str,
        step_id: str,
        tool_name: str,
        canonical_digest: str,
        grant_id: str | None,
        status: str,
        receipt: dict[str, Any],
    ) -> None:
        now = utc_now_iso()
        safe_receipt = redact_data(receipt, extra_secrets=self._secrets)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO execution_receipts (
                    idempotency_key, task_id, step_id, tool_name, canonical_digest,
                    grant_id, status, receipt_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(idempotency_key) DO UPDATE SET
                    grant_id = excluded.grant_id,
                    status = excluded.status,
                    receipt_json = excluded.receipt_json,
                    updated_at = excluded.updated_at
                """,
                (
                    idempotency_key,
                    task_id,
                    step_id,
                    tool_name,
                    canonical_digest,
                    grant_id,
                    status,
                    json.dumps(safe_receipt, default=str),
                    now,
                    now,
                ),
            )

    # --- Pending outcome reconciliation ---

    def save_pending_outcome(
        self,
        *,
        event_id: str,
        task_id: str,
        step_id: str,
        trace_id: str,
        payload_json: str,
        last_error: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO pending_outcomes (
                    event_id, task_id, step_id, trace_id, payload_json, created_at, attempts, last_error
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(event_id) DO UPDATE SET
                    attempts = pending_outcomes.attempts + 1,
                    last_error = excluded.last_error
                """,
                (event_id, task_id, step_id, trace_id, payload_json, now, last_error),
            )

    def list_pending_outcomes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pending_outcomes ORDER BY created_at ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_pending_outcome(self, event_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM pending_outcomes WHERE event_id = ?", (event_id,))

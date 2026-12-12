"""SQLite-backed scheduled messaging queue with Ed25519 approval & SentinelAgent verification."""

from __future__ import annotations

import hmac
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from personal_ai.agents.messaging.agent import MessagingAgent
from personal_ai.core.agent_registry.registry import AgentRegistry
from personal_ai.core.approvals.manager import ApprovalManager
from personal_ai.core.audit.manager import AuditManager
from personal_ai.core.permissions.manager import PermissionManager
from personal_ai.core.task_manager.manager import TaskManager
from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso
from personal_ai.integrations.computer.executor import resolve_step_paths_and_digest
from personal_ai.integrations.daily.scheduler import parse_datetime_to_utc, resolve_zoneinfo
from personal_ai.schemas.security import OutcomeStatus
from personal_ai.schemas.tasks import (
    ApprovalRequest,
    ApprovalStatus,
    ExecutionPlan,
    PlannedStep,
    StepStatus,
    TaskRecord,
    TaskStatus,
)

logger = logging.getLogger(__name__)


def build_scheduled_dispatch_arguments(
    *,
    job_id: str,
    conversation_id: str,
    text: str,
    idempotency_key: str,
    scheduled_for_utc: str,
) -> dict[str, Any]:
    """Canonical argument mapping bound into ApprovalRequest & SentinelAgent grants."""
    return {
        "conversation_id": conversation_id,
        "text": text,
        "idempotency_key": idempotency_key,
        "scheduled_for": scheduled_for_utc,
        "scheduled_job_id": job_id,
    }


def compute_scheduled_dispatch_digest(
    *,
    job_id: str,
    conversation_id: str,
    text: str,
    idempotency_key: str,
    scheduled_for_utc: str,
) -> tuple[dict[str, Any], str]:
    """Compute canonical digest payload & SHA-256 hex for a scheduled messaging_send step."""
    args = build_scheduled_dispatch_arguments(
        job_id=job_id,
        conversation_id=conversation_id,
        text=text,
        idempotency_key=idempotency_key,
        scheduled_for_utc=scheduled_for_utc,
    )
    payload, digest, _, _ = resolve_step_paths_and_digest(
        tool_name="messaging_send",
        operation="send",
        target_resource=conversation_id,
        arguments=args,
        allowed_workspaces=(),
    )
    return payload, digest


class ScheduledMessagingService:
    """Manages persistent future messaging jobs with strict non-bypassable SentinelAgent gating."""

    def __init__(
        self,
        *,
        store: SQLiteStore,
        task_manager: TaskManager,
        approval_manager: ApprovalManager,
        permission_manager: PermissionManager,
        agent_registry: AgentRegistry,
        audit_manager: AuditManager,
        messaging_agent: MessagingAgent,
        default_timezone: str = "UTC",
        claim_lease_sec: float = 30.0,
        retry_base_backoff_sec: float = 1.0,
        retry_max_backoff_sec: float = 60.0,
        default_max_attempts: int = 5,
    ) -> None:
        self._store = store
        self._tasks = task_manager
        self._approvals = approval_manager
        self._permissions = permission_manager
        self._agents = agent_registry
        self._audit = audit_manager
        self._messaging_agent = messaging_agent
        self.default_timezone, _ = resolve_zoneinfo(default_timezone)
        self._claim_lease_sec = float(claim_lease_sec)
        self._retry_base_backoff_sec = float(retry_base_backoff_sec)
        self._retry_max_backoff_sec = float(retry_max_backoff_sec)
        self._default_max_attempts = max(1, int(default_max_attempts))

    @staticmethod
    def step_id_for_job(job_id: str) -> str:
        return f"step-sched-{job_id}"

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM scheduled_messages WHERE id = ?",
                (job_id,),
            ).fetchone()
        return dict(row) if row else None

    def get_job_by_dispatch_task(self, task_id: str) -> dict[str, Any] | None:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM scheduled_messages WHERE dispatch_task_id = ?",
                (task_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_jobs(self, *, status: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM scheduled_messages"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY scheduled_for_utc ASC, created_at_utc DESC"
        with self._store.lock:
            rows = self._store.connection.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def schedule_message(
        self,
        *,
        conversation_id: str,
        text: str,
        scheduled_for: str | None = None,
        tz_name: str | None = None,
        idempotency_key: str | None = None,
        source_task_id: str | None = None,
        max_attempts: int | None = None,
        approval_ttl_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Persist a future scheduled message in 'pending_approval' state with a bound ApprovalRequest."""
        cleaned_text = text.strip()
        if not cleaned_text:
            raise ValueError("Scheduled message text must be non-empty")
        cid = conversation_id.strip() or "tg-chat-101"
        tz, _ = resolve_zoneinfo(tz_name, self.default_timezone)
        sched_utc = parse_datetime_to_utc(scheduled_for, tz_name=tz, default_offset_hours=1).isoformat()

        job_id = f"smsg-{uuid.uuid4().hex[:10]}"
        step_id = self.step_id_for_job(job_id)
        idem = (idempotency_key or f"sched-send:{job_id}").strip()
        attempts_cap = max(1, int(max_attempts or self._default_max_attempts))

        dispatch_args = build_scheduled_dispatch_arguments(
            job_id=job_id,
            conversation_id=cid,
            text=cleaned_text,
            idempotency_key=idem,
            scheduled_for_utc=sched_utc,
        )
        digest_payload, expected_digest = compute_scheduled_dispatch_digest(
            job_id=job_id,
            conversation_id=cid,
            text=cleaned_text,
            idempotency_key=idem,
            scheduled_for_utc=sched_utc,
        )

        plan = ExecutionPlan(
            plan_id=f"plan-sched-{job_id}",
            command_text=f"Send scheduled message to {cid} at {sched_utc}",
            intent_summary=f"Scheduled message dispatch ({cid} @ {sched_utc})",
            selected_agent_id="messaging-agent",
            steps=[
                PlannedStep(
                    step_id=step_id,
                    step_index=0,
                    title=f"Send scheduled message to {cid}",
                    agent_id="messaging-agent",
                    tool_name="messaging_send",
                    operation="send",
                    target_resource=cid,
                    arguments=dispatch_args,
                    requires_approval=True,
                    approval_reason="Sending a scheduled outbound message requires operator approval.",
                )
            ],
        )
        dispatch_task = self._tasks.create_task(command_text=plan.command_text, plan=plan)
        self._tasks.update_step(
            dispatch_task.id,
            step_id,
            status=StepStatus.AWAITING_APPROVAL,
            requires_approval=True,
        )
        self._tasks.update_status(
            dispatch_task.id,
            TaskStatus.AWAITING_APPROVAL,
            summary=f"Awaiting operator approval for scheduled send at {sched_utc}.",
        )

        manifest = self._agents.get("messaging-agent")
        preview_lines = [
            f"Trace ID: {dispatch_task.trace_id}",
            f"Scheduled Job: {job_id}",
            f"Scheduled For (UTC): {sched_utc} ({tz})",
            f"Recipient: {cid}",
            "Tool: messaging_send (send)",
            f"Arguments: {json.dumps(dispatch_args, sort_keys=True)}",
        ]
        approval = self._approvals.create_request(
            task_id=dispatch_task.id,
            step_id=step_id,
            action_type="send",
            summary=f"Approve scheduled message to {cid} for {sched_utc}",
            preview_text="\n".join(preview_lines),
            payload=digest_payload,
            requested_by_agent="messaging-agent",
            trace_id=dispatch_task.trace_id,
            tool_name="messaging_send",
            destination=cid,
            runtime_id=manifest.runtime_id if manifest else "runtime-messaging-agent",
            executor_id="runtime-executor",
            expires_in_seconds=approval_ttl_seconds,
        )

        now = utc_now_iso()
        provider_name = self._messaging_agent.provider.provider_name
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO scheduled_messages (
                    id, trace_id, conversation_id, provider, body_text,
                    scheduled_for_utc, timezone, idempotency_key,
                    source_task_id, dispatch_task_id, approval_id, approved_digest,
                    status, attempt_count, max_attempts, next_attempt_at_utc,
                    created_at_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', 0, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    dispatch_task.trace_id,
                    cid,
                    provider_name,
                    cleaned_text,
                    sched_utc,
                    tz,
                    idem,
                    source_task_id,
                    dispatch_task.id,
                    approval.id,
                    expected_digest,
                    attempts_cap,
                    sched_utc,
                    now,
                    now,
                ),
            )

        self._audit.record(
            trace_id=dispatch_task.trace_id,
            task_id=dispatch_task.id,
            actor_id="messaging-scheduler",
            event_type="SCHEDULED_MESSAGE_CREATED",
            decision="PENDING_APPROVAL",
            details={
                "job_id": job_id,
                "approval_id": approval.id,
                "conversation_id": cid,
                "scheduled_for_utc": sched_utc,
                "approved_digest": expected_digest,
            },
        )
        return {
            "job": self.get_job(job_id) or {},
            "task": self._tasks.get_task(dispatch_task.id) or dispatch_task,
            "approval": approval,
        }

    def on_approval_decision(
        self, approval: ApprovalRequest, *, approve: bool
    ) -> dict[str, Any] | None:
        """Synchronize scheduled message status after an operator approval decision."""
        job = self.get_job_by_dispatch_task(approval.task_id)
        if job is None:
            return None

        now_iso = utc_now_iso()
        if not approve:
            with self._store.lock, self._store.connection:
                self._store.connection.execute(
                    """
                    UPDATE scheduled_messages
                    SET status = 'cancelled',
                        last_error = 'rejected_by_operator',
                        claimed_by = NULL,
                        claimed_at_utc = NULL,
                        claim_expires_at_utc = NULL,
                        updated_at_utc = ?
                    WHERE id = ? AND status NOT IN ('sent', 'cancelled')
                    """,
                    (now_iso, job["id"]),
                )
            self._tasks.update_status(
                job["dispatch_task_id"],
                TaskStatus.CANCELLED,
                error_message="Operator rejected scheduled message.",
                completed=True,
            )
            self._audit.record(
                trace_id=job["trace_id"],
                task_id=job["dispatch_task_id"],
                actor_id="messaging-scheduler",
                event_type="SCHEDULED_MESSAGE_CANCELLED",
                decision="REJECTED",
                details={"job_id": job["id"], "approval_id": approval.id},
            )
            return self.get_job(job["id"])

        _, current_digest = compute_scheduled_dispatch_digest(
            job_id=job["id"],
            conversation_id=job["conversation_id"],
            text=job["body_text"],
            idempotency_key=job["idempotency_key"],
            scheduled_for_utc=job["scheduled_for_utc"],
        )
        if not hmac.compare_digest(current_digest, approval.canonical_digest) or not approval.approval_proof:
            with self._store.lock, self._store.connection:
                self._store.connection.execute(
                    """
                    UPDATE scheduled_messages
                    SET status = 'approval_required',
                        last_error = 'approval_payload_mismatch',
                        updated_at_utc = ?
                    WHERE id = ? AND status NOT IN ('sent', 'cancelled')
                    """,
                    (now_iso, job["id"]),
                )
            self._audit.record(
                trace_id=job["trace_id"],
                task_id=job["dispatch_task_id"],
                actor_id="messaging-scheduler",
                event_type="SCHEDULED_MESSAGE_REAUTH_REQUIRED",
                decision="MISMATCH",
                details={"job_id": job["id"], "approval_id": approval.id},
            )
            return self.get_job(job["id"])

        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'scheduled',
                    approval_id = ?,
                    approved_digest = ?,
                    last_error = NULL,
                    next_attempt_at_utc = scheduled_for_utc,
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    updated_at_utc = ?
                WHERE id = ? AND status IN ('pending_approval', 'approval_required', 'scheduled')
                """,
                (approval.id, approval.canonical_digest, now_iso, job["id"]),
            )
        self._tasks.update_step(
            job["dispatch_task_id"],
            self.step_id_for_job(job["id"]),
            status=StepStatus.PLANNED,
        )
        self._tasks.update_status(
            job["dispatch_task_id"],
            TaskStatus.PLANNED,
            summary=f"Approved for scheduled delivery at {job['scheduled_for_utc']}.",
        )
        self._audit.record(
            trace_id=job["trace_id"],
            task_id=job["dispatch_task_id"],
            actor_id="messaging-scheduler",
            event_type="SCHEDULED_MESSAGE_APPROVED",
            decision="SCHEDULED",
            details={
                "job_id": job["id"],
                "approval_id": approval.id,
                "scheduled_for_utc": job["scheduled_for_utc"],
            },
        )
        return self.get_job(job["id"])

    def on_step_edited(self, task_id: str, step_id: str) -> dict[str, Any] | None:
        """Invalidate scheduled status cleanly if the dispatch task step was edited."""
        job = self.get_job_by_dispatch_task(task_id)
        if job is None:
            return None
        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'approval_required',
                    approved_digest = NULL,
                    last_error = 'edited_requires_reapproval',
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    updated_at_utc = ?
                WHERE id = ? AND status NOT IN ('sent', 'cancelled')
                """,
                (now_iso, job["id"]),
            )
        return self.get_job(job["id"])

    def cancel_job(self, job_id: str, *, actor_id: str = "operator") -> dict[str, Any] | None:
        job = self.get_job(job_id)
        if job is None:
            return None
        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'cancelled',
                    last_error = 'cancelled_by_operator',
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    updated_at_utc = ?
                WHERE id = ? AND status != 'sent'
                """,
                (now_iso, job_id),
            )
        if job.get("dispatch_task_id"):
            self._tasks.update_status(
                job["dispatch_task_id"],
                TaskStatus.CANCELLED,
                error_message="Scheduled message cancelled by operator.",
                completed=True,
            )
        self._audit.record(
            trace_id=job["trace_id"],
            task_id=job.get("dispatch_task_id"),
            actor_id=actor_id,
            event_type="SCHEDULED_MESSAGE_CANCELLED",
            decision="CANCELLED",
            details={"job_id": job_id},
        )
        return self.get_job(job_id)

    def recover_stale_claims(self, *, now_utc: datetime | None = None) -> int:
        """Recover scheduled jobs stuck in 'processing' whose worker claim lease expired."""
        current = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = current.isoformat()
        recovered: list[tuple[dict[str, Any], str]] = []

        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            rows = self._store.connection.execute(
                """
                SELECT * FROM scheduled_messages
                WHERE status = 'processing'
                  AND claim_expires_at_utc IS NOT NULL
                  AND claim_expires_at_utc <= ?
                """,
                (now_iso,),
            ).fetchall()
            for row in rows:
                job = dict(row)
                _, current_digest = compute_scheduled_dispatch_digest(
                    job_id=job["id"],
                    conversation_id=job["conversation_id"],
                    text=job["body_text"],
                    idempotency_key=job["idempotency_key"],
                    scheduled_for_utc=job["scheduled_for_utc"],
                )
                step_id = self.step_id_for_job(job["id"])
                receipt = None
                if job.get("dispatch_task_id"):
                    receipt = self._store.get_receipt(
                        f"{job['dispatch_task_id']}:{step_id}:{current_digest}"
                    )
                if receipt and receipt.get("status") == "succeeded":
                    next_status = "sent"
                    err = None
                elif int(job.get("attempt_count") or 0) >= max(
                    1, int(job.get("max_attempts") or self._default_max_attempts)
                ):
                    next_status = "failed"
                    err = "claim_lease_expired_max_attempts"
                else:
                    next_status = "retry_wait"
                    err = "recovered_from_stale_worker_claim"

                cur = self._store.connection.execute(
                    """
                    UPDATE scheduled_messages
                    SET status = ?,
                        claimed_by = NULL,
                        claimed_at_utc = NULL,
                        claim_expires_at_utc = NULL,
                        next_attempt_at_utc = CASE WHEN ? = 'retry_wait' THEN ? ELSE next_attempt_at_utc END,
                        sent_at_utc = CASE WHEN ? = 'sent' THEN COALESCE(sent_at_utc, ?) ELSE sent_at_utc END,
                        last_error = ?,
                        updated_at_utc = ?
                    WHERE id = ? AND status = 'processing'
                    """,
                    (next_status, next_status, now_iso, next_status, now_iso, err, now_iso, job["id"]),
                )
                if cur.rowcount == 1:
                    recovered.append((job, next_status))

        for job, next_status in recovered:
            logger.warning(
                "Recovered stale scheduled message claim",
                extra={
                    "job_id": job["id"],
                    "trace_id": job["trace_id"],
                    "new_status": next_status,
                },
            )
            self._audit.record(
                trace_id=job["trace_id"],
                task_id=job.get("dispatch_task_id"),
                actor_id="messaging-worker",
                event_type="SCHEDULED_MESSAGE_CLAIM_RECOVERED",
                decision=next_status.upper(),
                details={"job_id": job["id"], "new_status": next_status},
            )
        return len(recovered)

    def dispatch_job_by_id(
        self,
        job_id: str,
        *,
        worker_id: str = "immediate-dispatch",
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically claim and dispatch one specific scheduled job if due and authorized."""
        current = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = current.isoformat()
        lease_expires = (current + timedelta(seconds=self._claim_lease_sec)).isoformat()
        claimed: dict[str, Any] | None = None
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            row = self._store.connection.execute(
                """
                SELECT * FROM scheduled_messages
                WHERE id = ?
                  AND ((status = 'scheduled' AND scheduled_for_utc <= ?)
                    OR (status = 'retry_wait' AND COALESCE(next_attempt_at_utc, scheduled_for_utc) <= ?))
                """,
                (job_id, now_iso, now_iso),
            ).fetchone()
            if row is not None:
                cur = self._store.connection.execute(
                    """
                    UPDATE scheduled_messages
                    SET status = 'processing',
                        claimed_by = ?,
                        claimed_at_utc = ?,
                        claim_expires_at_utc = ?,
                        attempt_count = attempt_count + 1,
                        updated_at_utc = ?
                    WHERE id = ? AND status IN ('scheduled', 'retry_wait')
                    """,
                    (worker_id, now_iso, lease_expires, now_iso, job_id),
                )
                if cur.rowcount == 1:
                    claimed = dict(
                        self._store.connection.execute(
                            "SELECT * FROM scheduled_messages WHERE id = ?", (job_id,)
                        ).fetchone()
                    )
        if claimed is None:
            return {"status": "not_claimed", "job": self.get_job(job_id)}
        return self._execute_claimed_job(claimed, worker_id=worker_id, now_utc=current)

    def process_due_messages(
        self,
        *,
        now_utc: datetime | None = None,
        worker_id: str = "msg-worker",
        claim_lease_sec: float | None = None,
    ) -> dict[str, Any]:
        """Atomically claim and dispatch all due, operator-approved scheduled messages."""
        current = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = current.isoformat()
        lease_sec = float(claim_lease_sec if claim_lease_sec is not None else self._claim_lease_sec)
        lease_expires = (current + timedelta(seconds=lease_sec)).isoformat()

        claimed: list[dict[str, Any]] = []
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            rows = self._store.connection.execute(
                """
                SELECT * FROM scheduled_messages
                WHERE (status = 'scheduled' AND scheduled_for_utc <= ?)
                   OR (status = 'retry_wait' AND COALESCE(next_attempt_at_utc, scheduled_for_utc) <= ?)
                ORDER BY scheduled_for_utc ASC
                """,
                (now_iso, now_iso),
            ).fetchall()
            for row in rows:
                job_id = row["id"]
                cur = self._store.connection.execute(
                    """
                    UPDATE scheduled_messages
                    SET status = 'processing',
                        claimed_by = ?,
                        claimed_at_utc = ?,
                        claim_expires_at_utc = ?,
                        attempt_count = attempt_count + 1,
                        updated_at_utc = ?
                    WHERE id = ? AND status IN ('scheduled', 'retry_wait')
                    """,
                    (worker_id, now_iso, lease_expires, now_iso, job_id),
                )
                if cur.rowcount == 1:
                    updated = self._store.connection.execute(
                        "SELECT * FROM scheduled_messages WHERE id = ?", (job_id,)
                    ).fetchone()
                    if updated is not None:
                        claimed.append(dict(updated))

        stats: dict[str, Any] = {
            "claimed": len(claimed),
            "sent": 0,
            "retried": 0,
            "reauth_required": 0,
            "failed": 0,
            "jobs": [],
        }
        for job in claimed:
            outcome = self._execute_claimed_job(job, worker_id=worker_id, now_utc=current)
            st = outcome["status"]
            if st == "sent":
                stats["sent"] += 1
            elif st == "retry_wait":
                stats["retried"] += 1
            elif st == "approval_required":
                stats["reauth_required"] += 1
            elif st == "failed":
                stats["failed"] += 1
            stats["jobs"].append(outcome["job"])
        return stats

    def _execute_claimed_job(
        self,
        job: dict[str, Any],
        *,
        worker_id: str,
        now_utc: datetime,
    ) -> dict[str, Any]:
        job_id = job["id"]
        trace_id = job["trace_id"]
        dispatch_task_id = job.get("dispatch_task_id")
        step_id = self.step_id_for_job(job_id)

        if not dispatch_task_id:
            return self._mark_permanent_failure(
                job,
                worker_id=worker_id,
                reason="missing_dispatch_task_binding",
            )

        task = self._tasks.get_task(dispatch_task_id)
        if task is None or not task.steps:
            return self._mark_permanent_failure(
                job,
                worker_id=worker_id,
                reason="dispatch_task_not_found",
            )
        step_rec = next((s for s in task.steps if s.id == step_id), task.steps[0])

        _, job_digest = compute_scheduled_dispatch_digest(
            job_id=job_id,
            conversation_id=job["conversation_id"],
            text=job["body_text"],
            idempotency_key=job["idempotency_key"],
            scheduled_for_utc=job["scheduled_for_utc"],
        )

        # Idempotent crash-recovery check before asking SentinelAgent or provider again
        idem_receipt_key = f"{dispatch_task_id}:{step_rec.id}:{job_digest}"
        existing_receipt = self._store.get_receipt(idem_receipt_key)
        if existing_receipt and existing_receipt.get("status") == "succeeded":
            return self._mark_sent(
                job,
                worker_id=worker_id,
                external_message_id=(
                    (existing_receipt.get("receipt") or {}).get("message", {}) or {}
                ).get("external_message_id"),
                step_id=step_rec.id,
                receipt_output=dict(existing_receipt["receipt"]),
            )

        _, step_digest, _, _ = resolve_step_paths_and_digest(
            tool_name=step_rec.tool_name,
            operation=step_rec.operation,
            target_resource=step_rec.target_resource,
            arguments=step_rec.arguments,
            allowed_workspaces=(),
        )

        # Verify local approval validity, expiry, and exact digest alignment before calling SentinelAgent
        reauth_reason = self._check_reauth_reason(
            job=job,
            task=task,
            step_id=step_rec.id,
            job_digest=job_digest,
            step_digest=step_digest,
            now_utc=now_utc,
        )
        if reauth_reason is not None:
            return self._require_reauthorization(
                job,
                task=task,
                step_id=step_rec.id,
                worker_id=worker_id,
                reason=reauth_reason,
            )

        planned = PlannedStep(
            step_id=step_rec.id,
            step_index=step_rec.step_index,
            title=step_rec.title,
            agent_id="messaging-agent",
            tool_name="messaging_send",
            operation="send",
            target_resource=job["conversation_id"],
            arguments=build_scheduled_dispatch_arguments(
                job_id=job_id,
                conversation_id=job["conversation_id"],
                text=job["body_text"],
                idempotency_key=job["idempotency_key"],
                scheduled_for_utc=job["scheduled_for_utc"],
            ),
            requires_approval=True,
        )

        prior_grant_id = str(job.get("authorized_grant_id") or "").strip() or None
        if prior_grant_id is not None:
            retry_perm = self._permissions.authorize_retry_delivery(
                task_id=task.id,
                trace_id=trace_id,
                step=planned,
                authorized_grant_id=prior_grant_id,
            )
            if not retry_perm.allowed:
                reason_lower = (retry_perm.reason or "").lower()
                if "unavailable" in reason_lower:
                    return self._schedule_retry(
                        job,
                        worker_id=worker_id,
                        reason=retry_perm.reason,
                        now_utc=now_utc,
                    )
                if retry_perm.requires_approval or any(
                    marker in reason_lower
                    for marker in ("expired", "invalidated", "approval")
                ):
                    return self._require_reauthorization(
                        job,
                        task=task,
                        step_id=step_rec.id,
                        worker_id=worker_id,
                        reason=retry_perm.reason,
                    )
                return self._mark_permanent_failure(
                    job,
                    worker_id=worker_id,
                    reason=retry_perm.reason,
                    step_id=step_rec.id,
                )
            self._tasks.update_step(task.id, step_rec.id, status=StepStatus.RUNNING)
            result = self._messaging_agent.execute_retry_send(
                planned,
                authorized_grant_id=prior_grant_id,
                canonical_digest=job_digest,
            )
            grant_id = prior_grant_id
        else:
            perm = self._permissions.authorize_step(
                task_id=task.id,
                trace_id=trace_id,
                step=planned,
                destination=job["conversation_id"],
            )
            if not perm.allowed:
                reason_lower = (perm.reason or "").lower()
                if "unavailable" in reason_lower:
                    return self._schedule_retry(
                        job,
                        worker_id=worker_id,
                        reason=perm.reason,
                        now_utc=now_utc,
                    )
                if perm.requires_approval or any(
                    marker in reason_lower
                    for marker in (
                        "operator_approval_",
                        "approval_digest_mismatch",
                        "missing cryptographic operator approval",
                        "operator approval required",
                    )
                ):
                    return self._require_reauthorization(
                        job,
                        task=task,
                        step_id=step_rec.id,
                        worker_id=worker_id,
                        reason=perm.reason,
                    )
                return self._mark_permanent_failure(
                    job,
                    worker_id=worker_id,
                    reason=perm.reason,
                    step_id=step_rec.id,
                )

            if perm.grant is None:
                return self._mark_permanent_failure(
                    job,
                    worker_id=worker_id,
                    reason="missing_execution_grant",
                    step_id=step_rec.id,
                )

            grant_id = perm.grant.grant_id
            with self._store.lock, self._store.connection:
                self._store.connection.execute(
                    "UPDATE scheduled_messages SET authorized_grant_id = ? WHERE id = ?",
                    (grant_id, job_id),
                )
            job["authorized_grant_id"] = grant_id
            self._tasks.update_step(task.id, step_rec.id, status=StepStatus.RUNNING)
            result = self._messaging_agent.execute_step(
                planned,
                grant=perm.grant,
                redeem_fn=lambda g, digest, workspace=None, destination=None: self._permissions.redeem_grant(
                    grant=g,
                    actual_argument_digest=digest,
                    workspace=workspace,
                    destination=destination,
                ),
            )
        manifest = self._agents.get("messaging-agent")
        runtime_id = manifest.runtime_id if manifest else "runtime-messaging-agent"

        if result.success and result.verified:
            self._store.save_receipt(
                idempotency_key=idem_receipt_key,
                task_id=task.id,
                step_id=step_rec.id,
                tool_name=planned.tool_name,
                canonical_digest=job_digest,
                grant_id=grant_id,
                status="succeeded",
                receipt=result.output,
            )
            outcome_ok, outcome_rec, outcome_err = self._permissions.record_outcome(
                task_id=task.id,
                trace_id=trace_id,
                runtime_id=runtime_id,
                tool_id=planned.tool_name,
                decision_or_grant_id=grant_id,
                outcome=OutcomeStatus.SUCCEEDED,
                duration_ms=result.duration_ms,
            )
            if not outcome_ok:
                self._store.save_pending_outcome(
                    event_id=outcome_rec.event_id,
                    task_id=task.id,
                    step_id=step_rec.id,
                    trace_id=trace_id,
                    payload_json=outcome_rec.model_dump_json(),
                    last_error=outcome_err,
                )
            ext_id = None
            if isinstance(result.output, dict):
                msg_dict = result.output.get("message")
                if isinstance(msg_dict, dict):
                    ext_id = msg_dict.get("external_message_id")
                elif isinstance(result.output.get("receipt"), dict):
                    ext_id = str(
                        (result.output["receipt"].get("result") or {}).get("message_id") or ""
                    ) or None
            return self._mark_sent(
                job,
                worker_id=worker_id,
                external_message_id=ext_id,
                step_id=step_rec.id,
                receipt_output=dict(result.output),
            )

        self._permissions.record_outcome(
            task_id=task.id,
            trace_id=trace_id,
            runtime_id=runtime_id,
            tool_id=planned.tool_name,
            decision_or_grant_id=grant_id,
            outcome=OutcomeStatus.FAILED,
            duration_ms=result.duration_ms,
            error_class="ScheduledSendFailed",
        )
        detail = result.verification_detail or {}
        err_msg = result.error_message or "scheduled_send_failed"
        if detail.get("retryable"):
            retry_after = detail.get("retry_after_seconds")
            return self._schedule_retry(
                job,
                worker_id=worker_id,
                reason=err_msg,
                now_utc=now_utc,
                retry_after_seconds=float(retry_after) if retry_after is not None else None,
            )
        return self._mark_permanent_failure(
            job,
            worker_id=worker_id,
            reason=err_msg,
            step_id=step_rec.id,
        )

    def _check_reauth_reason(
        self,
        *,
        job: dict[str, Any],
        task: TaskRecord,
        step_id: str,
        job_digest: str,
        step_digest: str,
        now_utc: datetime,
    ) -> str | None:
        if not hmac.compare_digest(job_digest, step_digest):
            return "approval_payload_mismatch"
        if not job.get("approved_digest") or not hmac.compare_digest(
            str(job["approved_digest"]), job_digest
        ):
            return "approval_payload_mismatch"

        matching = [a for a in task.approvals if a.step_id == step_id]
        if not matching:
            return "missing_approval"
        latest = matching[-1]
        if latest.id != job.get("approval_id"):
            # Must match the exact bound approval_id or an approved successor with matching digest
            if not any(
                a.id == job.get("approval_id")
                and a.status == ApprovalStatus.APPROVED
                and hmac.compare_digest(a.canonical_digest, job_digest)
                for a in matching
            ):
                return "approval_payload_mismatch"

        approved = self._approvals.verify_valid_approval(
            task_id=task.id,
            step_id=step_id,
            expected_digest=job_digest,
        )
        if approved is not None:
            if not approved.approval_proof:
                return "operator_approval_missing_signature"
            return None

        # Determine exact reason for re-authorization
        for apr in reversed(matching):
            if apr.status == ApprovalStatus.APPROVED:
                if apr.expires_at and now_utc > datetime.fromisoformat(apr.expires_at):
                    return "approval_expired"
                if not hmac.compare_digest(apr.canonical_digest, job_digest):
                    return "approval_payload_mismatch"
            if apr.status == ApprovalStatus.EXPIRED:
                return "approval_expired"
            if apr.status == ApprovalStatus.INVALIDATED:
                return "approval_invalidated"
        return "approval_required"

    def _require_reauthorization(
        self,
        job: dict[str, Any],
        *,
        task: TaskRecord,
        step_id: str,
        worker_id: str,
        reason: str,
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        for apr in task.approvals:
            if apr.step_id == step_id and apr.status in (
                ApprovalStatus.PENDING,
                ApprovalStatus.APPROVED,
            ):
                new_status = (
                    ApprovalStatus.EXPIRED if "expired" in reason else ApprovalStatus.INVALIDATED
                )
                upd = apr.model_copy(
                    update={
                        "status": new_status,
                        "invalidated_reason": reason,
                        "decided_at": now_iso,
                    }
                )
                self._store.save_approval(upd)

        dispatch_args = build_scheduled_dispatch_arguments(
            job_id=job["id"],
            conversation_id=job["conversation_id"],
            text=job["body_text"],
            idempotency_key=job["idempotency_key"],
            scheduled_for_utc=job["scheduled_for_utc"],
        )
        digest_payload, fresh_digest = compute_scheduled_dispatch_digest(
            job_id=job["id"],
            conversation_id=job["conversation_id"],
            text=job["body_text"],
            idempotency_key=job["idempotency_key"],
            scheduled_for_utc=job["scheduled_for_utc"],
        )
        self._tasks.update_step(
            task.id,
            step_id,
            status=StepStatus.AWAITING_APPROVAL,
            arguments=dispatch_args,
            target_resource=job["conversation_id"],
            requires_approval=True,
        )
        self._tasks.update_status(
            task.id,
            TaskStatus.AWAITING_APPROVAL,
            summary=f"Renewed operator approval required ({reason}) for scheduled message {job['id']}.",
        )
        manifest = self._agents.get("messaging-agent")
        preview_lines = [
            f"Trace ID: {task.trace_id}",
            f"Re-authorization Reason: {reason}",
            f"Scheduled Job: {job['id']}",
            f"Scheduled For (UTC): {job['scheduled_for_utc']} ({job['timezone']})",
            f"Recipient: {job['conversation_id']}",
            f"Arguments: {json.dumps(dispatch_args, sort_keys=True)}",
        ]
        fresh_req = self._approvals.create_request(
            task_id=task.id,
            step_id=step_id,
            action_type="send",
            summary=f"Re-approve scheduled message to {job['conversation_id']} ({reason})",
            preview_text="\n".join(preview_lines),
            payload=digest_payload,
            requested_by_agent="messaging-agent",
            trace_id=task.trace_id,
            tool_name="messaging_send",
            destination=job["conversation_id"],
            runtime_id=manifest.runtime_id if manifest else "runtime-messaging-agent",
            executor_id="runtime-executor",
        )

        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'approval_required',
                    approval_id = ?,
                    approved_digest = ?,
                    authorized_grant_id = NULL,
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    next_attempt_at_utc = NULL,
                    last_error = ?,
                    updated_at_utc = ?
                WHERE id = ? AND status = 'processing' AND claimed_by = ?
                """,
                (fresh_req.id, fresh_digest, reason[:500], now_iso, job["id"], worker_id),
            )

        logger.warning(
            "Scheduled message requires renewed authorization",
            extra={
                "job_id": job["id"],
                "trace_id": task.trace_id,
                "reason": reason,
                "new_approval_id": fresh_req.id,
            },
        )
        self._audit.record(
            trace_id=task.trace_id,
            task_id=task.id,
            actor_id=worker_id,
            event_type="SCHEDULED_MESSAGE_REAUTH_REQUIRED",
            decision="APPROVAL_REQUIRED",
            details={
                "job_id": job["id"],
                "reason": reason,
                "new_approval_id": fresh_req.id,
                "fresh_digest": fresh_digest,
            },
        )
        return {"status": "approval_required", "job": self.get_job(job["id"])}

    def _schedule_retry(
        self,
        job: dict[str, Any],
        *,
        worker_id: str,
        reason: str,
        now_utc: datetime,
        retry_after_seconds: float | None = None,
    ) -> dict[str, Any]:
        attempts = int(job.get("attempt_count") or 1)
        max_attempts = max(1, int(job.get("max_attempts") or self._default_max_attempts))
        if attempts >= max_attempts:
            return self._mark_permanent_failure(
                job,
                worker_id=worker_id,
                reason=f"max_attempts_exhausted: {reason}",
                step_id=self.step_id_for_job(job["id"]),
            )

        exp_delay = min(
            self._retry_max_backoff_sec,
            self._retry_base_backoff_sec * (2 ** max(0, attempts - 1)),
        )
        delay = max(exp_delay, float(retry_after_seconds or 0.0))
        next_try_iso = (now_utc + timedelta(seconds=delay)).isoformat()
        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'retry_wait',
                    next_attempt_at_utc = ?,
                    retry_after_seconds = ?,
                    last_error = ?,
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    updated_at_utc = ?
                WHERE id = ? AND status = 'processing' AND claimed_by = ?
                """,
                (next_try_iso, retry_after_seconds, reason[:500], now_iso, job["id"], worker_id),
            )
        logger.warning(
            "Scheduled message deferred for retry",
            extra={
                "job_id": job["id"],
                "trace_id": job["trace_id"],
                "attempt": attempts,
                "max_attempts": max_attempts,
                "delay_sec": delay,
                "retry_after_seconds": retry_after_seconds,
                "error": reason,
            },
        )
        self._audit.record(
            trace_id=job["trace_id"],
            task_id=job.get("dispatch_task_id"),
            actor_id=worker_id,
            event_type="SCHEDULED_MESSAGE_RATE_LIMITED"
            if retry_after_seconds is not None
            else "SCHEDULED_MESSAGE_RETRY_SCHEDULED",
            decision="RETRY_WAIT",
            details={
                "job_id": job["id"],
                "attempt_count": attempts,
                "max_attempts": max_attempts,
                "next_attempt_at_utc": next_try_iso,
                "retry_after_seconds": retry_after_seconds,
                "error": reason[:500],
            },
        )
        return {"status": "retry_wait", "job": self.get_job(job["id"])}

    def _mark_sent(
        self,
        job: dict[str, Any],
        *,
        worker_id: str,
        external_message_id: str | None,
        step_id: str,
        receipt_output: dict[str, Any],
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'sent',
                    external_message_id = ?,
                    sent_at_utc = ?,
                    last_error = NULL,
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    updated_at_utc = ?
                WHERE id = ? AND status = 'processing' AND claimed_by = ?
                """,
                (external_message_id, now_iso, now_iso, job["id"], worker_id),
            )
        if job.get("dispatch_task_id"):
            self._tasks.update_step(
                job["dispatch_task_id"],
                step_id,
                status=StepStatus.COMPLETED,
                output=receipt_output,
                verification={"scheduled_job_id": job["id"], "sent_at_utc": now_iso},
            )
            self._tasks.update_status(
                job["dispatch_task_id"],
                TaskStatus.COMPLETED,
                summary=f"Scheduled message {job['id']} delivered to {job['conversation_id']}.",
                completed=True,
            )
        logger.info(
            "Scheduled message sent",
            extra={
                "job_id": job["id"],
                "trace_id": job["trace_id"],
                "conversation_id": job["conversation_id"],
                "external_message_id": external_message_id,
            },
        )
        self._audit.record(
            trace_id=job["trace_id"],
            task_id=job.get("dispatch_task_id"),
            actor_id=worker_id,
            event_type="SCHEDULED_MESSAGE_SENT",
            decision="SENT",
            details={
                "job_id": job["id"],
                "conversation_id": job["conversation_id"],
                "external_message_id": external_message_id,
            },
        )
        return {"status": "sent", "job": self.get_job(job["id"])}

    def _mark_permanent_failure(
        self,
        job: dict[str, Any],
        *,
        worker_id: str,
        reason: str,
        step_id: str | None = None,
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'failed',
                    last_error = ?,
                    claimed_by = NULL,
                    claimed_at_utc = NULL,
                    claim_expires_at_utc = NULL,
                    updated_at_utc = ?
                WHERE id = ? AND status = 'processing' AND claimed_by = ?
                """,
                (reason[:500], now_iso, job["id"], worker_id),
            )
        if job.get("dispatch_task_id"):
            if step_id:
                self._tasks.update_step(
                    job["dispatch_task_id"],
                    step_id,
                    status=StepStatus.FAILED,
                    error_message=reason,
                )
            self._tasks.update_status(
                job["dispatch_task_id"],
                TaskStatus.FAILED,
                error_message=reason,
                completed=True,
            )
        logger.error(
            "Scheduled message failed permanently",
            extra={"job_id": job["id"], "trace_id": job["trace_id"], "reason": reason},
        )
        self._audit.record(
            trace_id=job["trace_id"],
            task_id=job.get("dispatch_task_id"),
            actor_id=worker_id,
            event_type="SCHEDULED_MESSAGE_FAILED",
            decision="FAILED",
            details={"job_id": job["id"], "reason": reason[:500]},
        )
        return {"status": "failed", "job": self.get_job(job["id"])}

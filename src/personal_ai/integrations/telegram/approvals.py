"""SQLite-backed Two-Step Human Approval Coordinator for Telegram Mobile Command Centre."""

from __future__ import annotations

import hmac
import json
import secrets
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from personal_ai.core.approvals.manager import ApprovalManager
from personal_ai.core.audit.manager import AuditManager
from personal_ai.core.task_manager.manager import TaskManager
from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso
from personal_ai.integrations.computer.executor import (
    WorkspaceBoundaryError,
    resolve_step_paths_and_digest,
)
from personal_ai.schemas.tasks import ApprovalRequest, ApprovalStatus, TaskRecord, TaskStepRecord


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _review_label(tool_name: str | None, operation: str | None) -> str:
    t = (tool_name or operation or "Action").lower()
    if "email" in t:
        return "Review Email"
    if "call" in t:
        return "Review Call"
    if "message" in t or "messaging" in t:
        return "Review Message"
    if "powershell" in t or "shell" in t:
        return "Review Command"
    if "delete" in t:
        return "Review Deletion"
    if "launch" in t or "app" in t:
        return "Review App Launch"
    return "Review Action"


class TelegramTwoStepApprovalCoordinator:
    """Enforces two independent human confirmations on Telegram bound to canonical digests."""

    def __init__(
        self,
        *,
        store: SQLiteStore,
        task_manager: TaskManager,
        approval_manager: ApprovalManager,
        audit_manager: AuditManager,
        allowed_workspaces: tuple[Path, ...] = (),
        callback_ttl_sec: float = 900.0,
        draft_lookup: Callable[[str], dict[str, Any] | None] | None = None,
    ) -> None:
        self._store = store
        self._tasks = task_manager
        self._approvals = approval_manager
        self._audit = audit_manager
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)
        self._callback_ttl_sec = max(30.0, float(callback_ttl_sec))
        self._draft_lookup = draft_lookup

    def _get_step_for_approval(
        self, apr: ApprovalRequest
    ) -> tuple[TaskRecord | None, TaskStepRecord | None]:
        task = self._tasks.get_task(apr.task_id)
        if task is None or not apr.step_id:
            return task, None
        for st in task.steps:
            if st.id == apr.step_id:
                return task, st
        return task, None

    def _verify_live_digest(
        self, apr: ApprovalRequest, step: TaskStepRecord | None
    ) -> tuple[bool, str]:
        if step is None:
            return True, "ok"
        try:
            _, live_digest, ws_root, resolved_dest = resolve_step_paths_and_digest(
                tool_name=step.tool_name,
                operation=step.operation,
                target_resource=step.target_resource,
                arguments=step.arguments,
                allowed_workspaces=self._allowed_workspaces,
            )
        except WorkspaceBoundaryError as exc:
            return False, f"Workspace boundary check failed: {exc}"
        if not hmac.compare_digest(live_digest, apr.canonical_digest):
            return False, "Action arguments changed after approval request creation"
        if apr.workspace and ws_root and apr.workspace != ws_root:
            return False, "Action workspace changed after approval request creation"
        expected_dest = resolved_dest or step.target_resource
        if apr.destination and expected_dest and apr.destination != expected_dest:
            return False, "Action destination changed after approval request creation"
        return True, "ok"

    def format_action_details(self, apr: ApprovalRequest) -> str:
        """Render human-readable action, recipient/destination, and arguments summary."""
        task, step = self._get_step_for_approval(apr)
        lines = [
            f"Summary: {apr.summary}",
            f"Approval ID: {apr.id}",
            f"Task ID: {apr.task_id}",
            f"Trace ID: {task.trace_id if task else '-'}",
            f"Agent: {apr.requested_by_agent}",
            f"Tool: {apr.tool_name or apr.action_type} ({apr.action_type})",
        ]
        if apr.workspace:
            lines.append(f"Workspace: {apr.workspace}")
        if apr.destination:
            lines.append(f"Destination: {apr.destination}")

        args = step.arguments if step else {}
        if apr.tool_name in {"email_send", "email_forward"} and self._draft_lookup is not None:
            draft_id = str(args.get("draft_id") or "")
            draft = self._draft_lookup(draft_id) if draft_id else None
            if isinstance(draft, dict):
                to_val = ", ".join(str(x) for x in (draft.get("to") or [])) or str(apr.destination or "-")
                cc_val = ", ".join(str(x) for x in (draft.get("cc") or []))
                att_val = ", ".join(str(x) for x in (draft.get("attachments") or [])) or "None"
                subj_val = str(draft.get("subject") or args.get("subject") or "(No subject)")
                body_val = str(draft.get("body_text") or "").strip()
                lines.append(f"Recipient: {to_val}")
                if cc_val:
                    lines.append(f"CC: {cc_val}")
                lines.append(f"Subject: {subj_val}")
                lines.append(f"Attachment: {att_val}")
                if body_val:
                    snippet = body_val[:400] + ("..." if len(body_val) > 400 else "")
                    lines.append(f"Body:\n{snippet}")
        elif args:
            lines.append(f"Arguments: {json.dumps(args, sort_keys=True)[:400]}")

        lines.append(f"Expires At: {apr.expires_at or 'none'}")
        lines.append(f"Digest: {apr.canonical_digest[:20]}...")
        return "\n".join(lines)

    def ensure_stage1_session(
        self,
        apr: ApprovalRequest,
        *,
        telegram_user_id: int,
        telegram_chat_id: int,
    ) -> dict[str, Any]:
        """Get an active review session or create a new Stage 1 session bound to digest."""
        task, _ = self._get_step_for_approval(apr)
        trace_id = task.trace_id if task else "-"
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        cb_exp = (now + timedelta(seconds=self._callback_ttl_sec)).isoformat()
        if apr.expires_at:
            apr_dt = _parse_iso(apr.expires_at)
            if apr_dt is not None and apr_dt < now + timedelta(seconds=self._callback_ttl_sec):
                cb_exp = apr_dt.isoformat()

        with self._store.lock, self._store.connection:
            existing = self._store.connection.execute(
                """
                SELECT * FROM telegram_approval_sessions
                WHERE approval_id = ? AND canonical_digest = ?
                  AND telegram_user_id = ? AND telegram_chat_id = ?
                  AND stage IN ('pending_review', 'stage1_reviewed')
                ORDER BY created_at DESC LIMIT 1
                """,
                (apr.id, apr.canonical_digest, telegram_user_id, telegram_chat_id),
            ).fetchone()
            if existing is not None:
                exp_dt = _parse_iso(existing["callback_expires_at"])
                if exp_dt is None or now <= exp_dt:
                    return dict(existing)

            sess_id = f"tga-{uuid.uuid4().hex[:12]}"
            review_token = secrets.token_urlsafe(12)
            self._store.connection.execute(
                """
                INSERT INTO telegram_approval_sessions (
                    id, approval_id, task_id, step_id, trace_id, canonical_digest,
                    telegram_user_id, telegram_chat_id, stage, review_token,
                    confirm_token, callback_expires_at, approval_expires_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', ?, NULL, ?, ?, ?, ?)
                """,
                (
                    sess_id,
                    apr.id,
                    apr.task_id,
                    apr.step_id,
                    trace_id,
                    apr.canonical_digest,
                    telegram_user_id,
                    telegram_chat_id,
                    review_token,
                    cb_exp,
                    apr.expires_at,
                    now_iso,
                    now_iso,
                ),
            )
            row = self._store.connection.execute(
                "SELECT * FROM telegram_approval_sessions WHERE id = ?", (sess_id,)
            ).fetchone()
        return dict(row)

    def build_stage1_prompt(self, apr: ApprovalRequest, session: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """Build Stage 1 review prompt and inline keyboard."""
        review_btn = _review_label(apr.tool_name, apr.action_type)
        details = self.format_action_details(apr)
        text = (
            "APPROVAL REQUIRED — STEP 1 OF 2 (REVIEW)\n\n"
            f"{details}\n\n"
            "Review complete action details above before confirming."
        )
        tok = session["review_token"]
        markup = {
            "inline_keyboard": [
                [
                    {"text": review_btn, "callback_data": f"tg:rev:{tok}"},
                    {"text": "Reject", "callback_data": f"tg:rej:{tok}"},
                ]
            ]
        }
        return text, markup

    def build_stage2_prompt(self, apr: ApprovalRequest, session: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """Build Stage 2 explicit confirmation prompt and inline keyboard."""
        details = self.format_action_details(apr)
        text = (
            "FINAL CONFIRMATION — STEP 2 OF 2\n\n"
            "Do you want to proceed with this exact action?\n\n"
            f"{details}\n\n"
            "Confirming generates your Ed25519 operator proof and requests SentinelAgent authorization."
        )
        tok = session["confirm_token"]
        markup = {
            "inline_keyboard": [
                [
                    {"text": "Confirm Approval", "callback_data": f"tg:cnf:{tok}"},
                    {"text": "Reject", "callback_data": f"tg:rej:{tok}"},
                ]
            ]
        }
        return text, markup

    def attach_message_id(self, session_id: str, message_id: int) -> None:
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                "UPDATE telegram_approval_sessions SET message_id = ?, updated_at = ? WHERE id = ?",
                (int(message_id), utc_now_iso(), session_id),
            )

    def begin_stage1_by_approval_id(
        self,
        approval_id: str,
        *,
        telegram_user_id: int,
        telegram_chat_id: int,
        update_id: int,
    ) -> dict[str, Any]:
        """Handle '/approve <approval_id>' text command by issuing Stage 2 prompt (never executes in 1 step)."""
        apr = self._store.get_approval(approval_id)
        if apr is None:
            return {"ok": False, "error": f"Unknown approval request '{approval_id}'."}
        if apr.status != ApprovalStatus.PENDING:
            return {"ok": False, "error": f"Approval '{approval_id}' is already {apr.status.value}."}
        session = self.ensure_stage1_session(
            apr,
            telegram_user_id=telegram_user_id,
            telegram_chat_id=telegram_chat_id,
        )
        return self._advance_to_stage2(
            session,
            apr,
            telegram_user_id=telegram_user_id,
            telegram_chat_id=telegram_chat_id,
            update_id=update_id,
        )

    def handle_callback(
        self,
        *,
        action: str,
        token: str,
        telegram_user_id: int,
        telegram_chat_id: int,
        update_id: int,
        decide_fn: Callable[[str, bool, str, str], tuple[ApprovalRequest, TaskRecord | None]],
    ) -> dict[str, Any]:
        """Process 'rev', 'cnf', or 'rej' callback query strictly with ownership and replay checks."""
        now = datetime.now(timezone.utc)
        with self._store.lock:
            if action == "rev":
                row = self._store.connection.execute(
                    "SELECT * FROM telegram_approval_sessions WHERE review_token = ?", (token,)
                ).fetchone()
            elif action == "cnf":
                row = self._store.connection.execute(
                    "SELECT * FROM telegram_approval_sessions WHERE confirm_token = ?", (token,)
                ).fetchone()
            elif action == "rej":
                row = self._store.connection.execute(
                    """
                    SELECT * FROM telegram_approval_sessions
                    WHERE review_token = ? OR confirm_token = ?
                    """,
                    (token, token),
                ).fetchone()
            else:
                return {"ok": False, "error": "Unsupported callback action."}

        if row is None:
            return {"ok": False, "error": "Unknown or expired approval button."}
        session = dict(row)

        if (
            int(session["telegram_user_id"]) != int(telegram_user_id)
            or int(session["telegram_chat_id"]) != int(telegram_chat_id)
        ):
            self._audit.record(
                trace_id=str(session["trace_id"]),
                task_id=str(session["task_id"]),
                actor_id=f"telegram:{telegram_user_id}",
                event_type="TELEGRAM_CALLBACK_OWNERSHIP_DENIED",
                decision="DENY",
                details={"session_id": session["id"], "approval_id": session["approval_id"]},
            )
            return {"ok": False, "error": "Unauthorized callback owner."}

        cb_exp = _parse_iso(session.get("callback_expires_at"))
        if cb_exp is not None and now > cb_exp:
            self._mark_session_stage(session["id"], "expired")
            return {"ok": False, "error": "Approval confirmation button expired."}

        apr = self._store.get_approval(str(session["approval_id"]))
        if apr is None:
            self._mark_session_stage(session["id"], "invalidated")
            return {"ok": False, "error": "Underlying approval request no longer exists."}

        if action == "rej":
            return self._reject_session(
                session,
                apr,
                telegram_user_id=telegram_user_id,
                update_id=update_id,
                decide_fn=decide_fn,
            )

        if apr.status != ApprovalStatus.PENDING:
            self._mark_session_stage(session["id"], "invalidated")
            return {"ok": False, "error": f"Approval '{apr.id}' is no longer pending ({apr.status.value})."}

        apr_exp = _parse_iso(apr.expires_at)
        if apr_exp is not None and now > apr_exp:
            self._mark_session_stage(session["id"], "expired")
            return {"ok": False, "error": f"Approval '{apr.id}' has expired."}

        _, step = self._get_step_for_approval(apr)
        digest_ok, digest_reason = self._verify_live_digest(apr, step)
        if not digest_ok or not hmac.compare_digest(apr.canonical_digest, str(session["canonical_digest"])):
            self._approvals.invalidate_for_task_edit(
                task_id=apr.task_id,
                reason=digest_reason,
                actor_id=f"telegram:{telegram_user_id}",
                trace_id=str(session["trace_id"]),
            )
            self._mark_session_stage(session["id"], "invalidated")
            return {
                "ok": False,
                "error": f"Approval invalidated because action changed: {digest_reason}",
            }

        if action == "rev":
            return self._advance_to_stage2(
                session,
                apr,
                telegram_user_id=telegram_user_id,
                telegram_chat_id=telegram_chat_id,
                update_id=update_id,
            )

        # action == "cnf": Stage 2 explicit human confirmation -> verify separate update & single-use
        return self._confirm_stage2(
            session,
            apr,
            telegram_user_id=telegram_user_id,
            update_id=update_id,
            decide_fn=decide_fn,
        )

    def _mark_session_stage(self, session_id: str, stage: str) -> None:
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                "UPDATE telegram_approval_sessions SET stage = ?, updated_at = ? WHERE id = ?",
                (stage, utc_now_iso(), session_id),
            )

    def _advance_to_stage2(
        self,
        session: dict[str, Any],
        apr: ApprovalRequest,
        *,
        telegram_user_id: int,
        telegram_chat_id: int,
        update_id: int,
    ) -> dict[str, Any]:
        confirm_token = secrets.token_urlsafe(12)
        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            cur = self._store.connection.execute(
                """
                UPDATE telegram_approval_sessions
                SET stage = 'stage1_reviewed',
                    confirm_token = ?,
                    stage1_update_id = ?,
                    updated_at = ?
                WHERE id = ? AND stage IN ('pending_review', 'stage1_reviewed')
                """,
                (confirm_token, int(update_id), now_iso, session["id"]),
            )
            if cur.rowcount != 1:
                self._store.connection.rollback()
                return {
                    "ok": False,
                    "error": f"Approval session '{session['id']}' is already finalized ({session['stage']}).",
                }
            updated = dict(
                self._store.connection.execute(
                    "SELECT * FROM telegram_approval_sessions WHERE id = ?", (session["id"],)
                ).fetchone()
            )
        self._audit.record(
            trace_id=str(session["trace_id"]),
            task_id=apr.task_id,
            actor_id=f"operator:telegram:{telegram_user_id}",
            event_type="TELEGRAM_APPROVAL_STAGE1_REVIEWED",
            decision="REVIEWED",
            details={
                "approval_id": apr.id,
                "session_id": session["id"],
                "update_id": update_id,
            },
        )
        text, markup = self.build_stage2_prompt(apr, updated)
        return {
            "ok": True,
            "stage": "stage1_reviewed",
            "session": updated,
            "message_text": text,
            "reply_markup": markup,
            "toast": "Step 1 complete. Confirm step 2 to execute.",
        }

    def _confirm_stage2(
        self,
        session: dict[str, Any],
        apr: ApprovalRequest,
        *,
        telegram_user_id: int,
        update_id: int,
        decide_fn: Callable[[str, bool, str, str], tuple[ApprovalRequest, TaskRecord | None]],
    ) -> dict[str, Any]:
        if session["stage"] != "stage1_reviewed":
            return {
                "ok": False,
                "error": (
                    "Two-step approval requires Review (Step 1) before Final Confirm (Step 2)."
                    if session["stage"] == "pending_review"
                    else f"Approval button already consumed (state={session['stage']})."
                ),
            }
        if session.get("stage1_update_id") is not None and int(session["stage1_update_id"]) == int(update_id):
            return {"ok": False, "error": "Step 1 and Step 2 confirmations must be separate actions."}

        now_iso = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            cur = self._store.connection.execute(
                """
                UPDATE telegram_approval_sessions
                SET stage = 'confirming',
                    stage2_update_id = ?,
                    updated_at = ?
                WHERE id = ? AND stage = 'stage1_reviewed' AND confirm_token = ?
                """,
                (int(update_id), now_iso, session["id"], session["confirm_token"]),
            )
            if cur.rowcount != 1:
                self._store.connection.rollback()
                return {"ok": False, "error": "Approval confirmation already processed."}

        self._audit.record(
            trace_id=str(session["trace_id"]),
            task_id=apr.task_id,
            actor_id=f"operator:telegram:{telegram_user_id}",
            event_type="TELEGRAM_APPROVAL_STAGE2_CONFIRMED",
            decision="CONFIRMED",
            details={"approval_id": apr.id, "session_id": session["id"], "update_id": update_id},
        )

        try:
            decided, task = decide_fn(
                apr.id,
                True,
                f"operator:telegram:{telegram_user_id}",
                "Two-step operator confirmation via Telegram",
            )
        except Exception:
            self._mark_session_stage(session["id"], "failed")
            raise
        self._mark_session_stage(session["id"], "confirmed")
        return {
            "ok": True,
            "stage": "confirmed",
            "approval": decided,
            "task": task,
            "session": session,
            "toast": "Confirmed. Security check & execution complete.",
        }

    def _reject_session(
        self,
        session: dict[str, Any],
        apr: ApprovalRequest,
        *,
        telegram_user_id: int,
        update_id: int,
        decide_fn: Callable[[str, bool, str, str], tuple[ApprovalRequest, TaskRecord | None]],
    ) -> dict[str, Any]:
        with self._store.lock, self._store.connection:
            self._store.connection.execute("BEGIN IMMEDIATE")
            cur = self._store.connection.execute(
                """
                UPDATE telegram_approval_sessions
                SET stage = 'rejected',
                    stage2_update_id = ?,
                    updated_at = ?
                WHERE id = ? AND stage IN ('pending_review', 'stage1_reviewed')
                """,
                (int(update_id), utc_now_iso(), session["id"]),
            )
            if cur.rowcount != 1:
                self._store.connection.rollback()
                return {"ok": False, "error": f"Approval session already finalized ({session['stage']})."}

        decided, task = decide_fn(
            apr.id,
            False,
            f"operator:telegram:{telegram_user_id}",
            "Rejected by operator via Telegram",
        )
        self._audit.record(
            trace_id=str(session["trace_id"]),
            task_id=apr.task_id,
            actor_id=f"operator:telegram:{telegram_user_id}",
            event_type="TELEGRAM_APPROVAL_REJECTED",
            decision="REJECT",
            details={"approval_id": apr.id, "session_id": session["id"], "update_id": update_id},
        )
        return {
            "ok": True,
            "stage": "rejected",
            "approval": decided,
            "task": task,
            "toast": "Action rejected.",
        }

    def list_pending_sessions(self, *, limit: int = 25) -> list[dict[str, Any]]:
        with self._store.lock:
            rows = self._store.connection.execute(
                """
                SELECT * FROM telegram_approval_sessions
                WHERE stage IN ('pending_review', 'stage1_reviewed')
                ORDER BY updated_at DESC LIMIT ?
                """,
                (max(1, limit),),
            ).fetchall()
        return [dict(r) for r in rows]

"""Task Manager tracking persistent task state, step progress, edits, and cancellations."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from personal_ai.core.approvals.manager import ApprovalManager
from personal_ai.core.audit.manager import AuditManager
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.schemas.security import utc_now_iso
from personal_ai.schemas.tasks import (
    ExecutionPlan,
    StepStatus,
    TaskRecord,
    TaskStatus,
    TaskStepRecord,
)


class TaskManager:
    """Durable store coordinator for personal assistant tasks and execution steps."""

    def __init__(
        self,
        store: SQLiteStore,
        approval_manager: ApprovalManager,
        audit_manager: AuditManager,
    ) -> None:
        self._store = store
        self._approvals = approval_manager
        self._audit = audit_manager

    def create_task(self, *, command_text: str, plan: ExecutionPlan) -> TaskRecord:
        task_id = f"task-{uuid4().hex[:12]}"
        trace_id = f"trace-{uuid4().hex[:16]}"
        now = utc_now_iso()
        steps = [
            TaskStepRecord(
                id=s.step_id,
                task_id=task_id,
                step_index=s.step_index,
                title=s.title,
                agent_id=s.agent_id,
                tool_name=s.tool_name,
                operation=s.operation,
                target_resource=s.target_resource,
                arguments=s.arguments,
                requires_approval=s.requires_approval,
                depends_on=list(s.depends_on),
                status=StepStatus.PLANNED,
                updated_at=now,
            )
            for s in plan.steps
        ]
        task = TaskRecord(
            id=task_id,
            command_text=command_text,
            status=TaskStatus.PLANNED,
            selected_agent_id=plan.selected_agent_id,
            plan=plan,
            trace_id=trace_id,
            created_at=now,
            updated_at=now,
            steps=steps,
        )
        self._store.save_task(task)
        self._audit.record(
            trace_id=trace_id,
            task_id=task_id,
            actor_id="command-centre",
            event_type="TASK_PLANNED",
            details={
                "agent": plan.selected_agent_id,
                "steps_count": len(steps),
            },
        )
        return self.get_task(task_id) or task

    def get_task(self, task_id: str) -> TaskRecord | None:
        return self._store.get_task(task_id)

    def list_tasks(
        self, *, limit: int = 50, status: TaskStatus | str | None = None
    ) -> list[TaskRecord]:
        return self._store.list_tasks(limit=limit, status=status)

    def update_status(
        self,
        task_id: str,
        status: TaskStatus,
        *,
        summary: str | None = None,
        error_message: str | None = None,
        started: bool = False,
        completed: bool = False,
    ) -> TaskRecord:
        task = self._store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown task '{task_id}'")
        now = utc_now_iso()
        updates: dict[str, Any] = {
            "status": status,
            "updated_at": now,
        }
        if summary is not None:
            updates["summary"] = summary
        if error_message is not None:
            updates["error_message"] = error_message
        if started and task.started_at is None:
            updates["started_at"] = now
        if completed:
            updates["completed_at"] = now
        updated = task.model_copy(update=updates)
        self._store.save_task(updated)
        return self.get_task(task_id) or updated

    def update_step(
        self,
        task_id: str,
        step_id: str,
        *,
        status: StepStatus,
        requires_approval: bool | None = None,
        arguments: dict[str, Any] | None = None,
        target_resource: str | None = None,
        output: dict[str, Any] | None = None,
        verification: dict[str, Any] | None = None,
        error_message: str | None = None,
    ) -> TaskRecord:
        task = self._store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown task '{task_id}'")
        now = utc_now_iso()
        new_steps: list[TaskStepRecord] = []
        found = False
        for step in task.steps:
            if step.id == step_id:
                found = True
                new_steps.append(
                    step.model_copy(
                        update={
                            "status": status,
                            "requires_approval": step.requires_approval if requires_approval is None else requires_approval,
                            "arguments": step.arguments if arguments is None else arguments,
                            "target_resource": step.target_resource if target_resource is None else target_resource,
                            "output": output if output is not None else step.output,
                            "verification": verification
                            if verification is not None
                            else step.verification,
                            "error_message": error_message,
                            "updated_at": now,
                        }
                    )
                )
            else:
                new_steps.append(step)
        if not found:
            raise KeyError(f"Unknown step '{step_id}' on task '{task_id}'")
        updated = task.model_copy(update={"steps": new_steps, "updated_at": now})
        self._store.save_task(updated)
        return self.get_task(task_id) or updated

    def edit_step_arguments(
        self,
        task_id: str,
        step_id: str,
        *,
        new_arguments: dict[str, Any],
        actor_id: str,
    ) -> TaskRecord:
        """Edit a planned step's arguments and invalidate any existing approvals."""
        task = self._store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown task '{task_id}'")
        if task.status in (TaskStatus.RUNNING, TaskStatus.COMPLETED, TaskStatus.CANCELLED):
            raise ValueError(f"Cannot edit task in state '{task.status.value}'")

        now = utc_now_iso()
        found = False
        new_steps: list[TaskStepRecord] = []
        for s in task.steps:
            if s.id == step_id:
                found = True
                new_steps.append(
                    s.model_copy(update={"arguments": new_arguments, "updated_at": now})
                )
            else:
                new_steps.append(s)
        if not found:
            raise KeyError(f"Unknown step '{step_id}'")

        new_plan = task.plan
        if new_plan is not None:
            updated_planned = [
                ps.model_copy(update={"arguments": new_arguments}) if ps.step_id == step_id else ps
                for ps in new_plan.steps
            ]
            new_plan = new_plan.model_copy(update={"steps": updated_planned})

        updated = task.model_copy(
            update={
                "steps": new_steps,
                "plan": new_plan,
                "status": TaskStatus.PLANNED,
                "updated_at": now,
            }
        )
        self._store.save_task(updated)
        self._approvals.invalidate_for_task_edit(
            task_id=task_id,
            reason="step_arguments_modified",
            actor_id=actor_id,
            trace_id=task.trace_id,
        )
        return self.get_task(task_id) or updated

    def request_cancel(self, task_id: str, *, actor_id: str) -> TaskRecord:
        task = self._store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown task '{task_id}'")
        now = utc_now_iso()
        new_steps = [
            s.model_copy(update={"status": StepStatus.CANCELLED, "updated_at": now})
            if s.status in (StepStatus.PLANNED, StepStatus.AWAITING_APPROVAL)
            else s
            for s in task.steps
        ]
        new_status = (
            TaskStatus.CANCELLED
            if task.status in (TaskStatus.PLANNED, TaskStatus.AWAITING_APPROVAL, TaskStatus.APPROVED)
            else TaskStatus.CANCELLED
        )
        updated = task.model_copy(
            update={
                "cancel_requested": True,
                "status": new_status,
                "steps": new_steps,
                "summary": task.summary or "Task cancelled by operator.",
                "updated_at": now,
                "completed_at": now,
            }
        )
        self._store.save_task(updated)
        self._approvals.invalidate_for_task_edit(
            task_id=task_id,
            reason="task_cancelled",
            actor_id=actor_id,
            trace_id=task.trace_id,
        )
        self._audit.record(
            trace_id=task.trace_id,
            task_id=task_id,
            actor_id=actor_id,
            event_type="TASK_CANCELLED",
            decision="CANCELLED",
            details={"previous_status": task.status.value},
        )
        return self.get_task(task_id) or updated

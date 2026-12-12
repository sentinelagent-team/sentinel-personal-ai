"""Daily Assistant handling personal tasks, persistent reminders, schedules, and briefings."""

from __future__ import annotations

from collections.abc import Callable

from personal_ai.agents.base.agent import BaseAgent, verify_and_redeem_step
from personal_ai.integrations.daily.scheduler import DailyAssistantStore
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


class DailyAgent(BaseAgent):
    """Manages tasks, timezone-aware persistent reminders, events, and briefings."""

    def __init__(self, manifest: AgentManifest, store: DailyAssistantStore) -> None:
        self.manifest = manifest
        self.store = store

    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 10.0,
    ) -> ToolExecutionResult:
        blocked = verify_and_redeem_step(self.manifest, step, grant=grant, redeem_fn=redeem_fn)
        if blocked is not None:
            return blocked

        args = step.arguments
        try:
            if step.tool_name == "daily_create_task":
                task = self.store.create_task(
                    title=str(args.get("title") or step.target_resource or "Untitled Task"),
                    notes=str(args.get("notes", "")),
                    due_at=args.get("due_at"),
                    tz_name=args.get("timezone"),
                    priority=str(args.get("priority", "normal")),
                    recurrence_rule=args.get("recurrence_rule"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=task,
                    verification_detail={"task_id": task.get("id")},
                )
            if step.tool_name == "daily_update_task":
                task_id = str(args.get("task_id") or step.target_resource or "")
                updated = self.store.update_task(
                    task_id,
                    title=args.get("title"),
                    notes=args.get("notes"),
                    due_at=args.get("due_at"),
                    priority=args.get("priority"),
                    recurrence_rule=args.get("recurrence_rule"),
                    status=args.get("status"),
                    tz_name=args.get("timezone"),
                )
                if updated is None:
                    return ToolExecutionResult(
                        success=False,
                        verified=False,
                        tool_id=step.tool_name,
                        error_message=f"Daily task '{task_id}' not found",
                    )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=updated,
                    verification_detail={"task_id": updated.get("id")},
                )
            if step.tool_name == "daily_complete_task":
                task_id = str(args.get("task_id") or step.target_resource or "")
                res = self.store.complete_task(task_id)
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=res,
                    verification_detail={"completed_id": task_id},
                )
            if step.tool_name == "daily_delete_task":
                task_id = str(args.get("task_id") or step.target_resource or "")
                deleted = self.store.delete_task(task_id)
                return ToolExecutionResult(
                    success=deleted,
                    verified=deleted,
                    tool_id=step.tool_name,
                    output={"deleted": deleted, "task_id": task_id},
                    error_message=None if deleted else f"Daily task '{task_id}' not found",
                )
            if step.tool_name == "daily_list_tasks":
                tasks = self.store.list_tasks(
                    status=args.get("status"),
                    include_completed=bool(args.get("include_completed", True)),
                    overdue_only=bool(args.get("overdue_only", False)),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"tasks": tasks, "count": len(tasks)},
                    verification_detail={"count": len(tasks)},
                )
            if step.tool_name == "daily_create_reminder":
                rem = self.store.create_reminder(
                    title=str(args.get("title") or step.target_resource or "Follow up"),
                    remind_at=args.get("remind_at"),
                    tz_name=args.get("timezone"),
                    task_id=args.get("task_id"),
                    recurrence_rule=args.get("recurrence_rule"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=rem,
                    verification_detail={"reminder_id": rem.get("id")},
                )
            if step.tool_name == "daily_schedule_event":
                ev = self.store.schedule_event(
                    title=str(args.get("title") or step.target_resource or "Calendar Event"),
                    start_at=str(args.get("start_at") or "tomorrow 10:00"),
                    end_at=args.get("end_at"),
                    tz_name=args.get("timezone"),
                    location=str(args.get("location", "")),
                    notes=str(args.get("notes", "")),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=ev,
                    verification_detail={"event_id": ev.get("id")},
                )
            if step.tool_name == "daily_briefing":
                briefing = self.store.generate_daily_briefing(
                    tz_name=args.get("timezone"),
                    email_summary=args.get("email_summary"),
                    messaging_summary=args.get("messaging_summary"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=briefing,
                    verification_detail={"open_tasks": briefing["open_tasks_count"]},
                )
            if step.tool_name == "daily_weekly_summary":
                summary = self.store.generate_weekly_summary(tz_name=args.get("timezone"))
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=summary,
                    verification_detail={"open_tasks": summary["open_tasks_count"]},
                )
        except Exception as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=str(exc),
            )

        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message=f"Unsupported DailyAgent tool '{step.tool_name}'",
        )

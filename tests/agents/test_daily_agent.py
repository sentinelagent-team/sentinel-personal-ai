"""Tests for Daily Assistant tasks, recurrence, timezone reminders, and briefings."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.schemas.tasks import ExecutionPlan, PlannedStep, TaskStatus


def _settings(tmp_path: Path) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "daily_test.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="daily-op-token-1234",
        timezone="Asia/Kolkata",
        security_mode="mock",
        model_provider="mock",
    )


def test_daily_tasks_recurrence_due_reminders_no_duplicates_and_briefing(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)

    # Create recurring task and complete -> spawns next occurrence automatically
    created = centre.daily_store.create_task(
        title="Daily security review",
        due_at="2026-12-08T09:00:00",
        tz_name="Asia/Kolkata",
        priority="high",
        recurrence_rule="daily",
    )
    assert created["timezone"] == "Asia/Kolkata"
    assert created["due_at"].endswith("+00:00")

    res = centre.daily_store.complete_task(created["id"])
    assert res["completed"]["status"] == "completed"
    assert res["next_recurrence"] is not None
    assert res["next_recurrence"]["status"] == "pending"

    # Due reminder fires ONCE and never duplicates across restarts/subsequent polls
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    rem = centre.daily_store.create_reminder(title="Submit timesheet", remind_at=past)
    first_poll = centre.daily_store.poll_due_reminders()
    assert len(first_poll) == 1
    assert first_poll[0]["id"] == rem["id"]
    second_poll = centre.daily_store.poll_due_reminders()
    assert second_poll == []

    # Daily briefing command
    brief_task = centre.submit_command("Give me my daily briefing", execute=True)
    assert brief_task.status == TaskStatus.COMPLETED
    assert brief_task.steps[0].output["open_tasks_count"] >= 1

    # Deleting a daily task via Command Centre requires approval
    plan = ExecutionPlan(
        plan_id="plan-del-daily",
        command_text="Delete daily task",
        intent_summary="Delete daily task",
        selected_agent_id="daily-agent",
        steps=[
            PlannedStep(
                step_id="s1",
                step_index=0,
                title="Delete task",
                agent_id="daily-agent",
                tool_name="daily_delete_task",
                operation="delete",
                target_resource=res["next_recurrence"]["id"],
                arguments={"task_id": res["next_recurrence"]["id"]},
                requires_approval=True,
            )
        ],
    )
    del_task = centre.task_manager.create_task(command_text="Delete daily task", plan=plan)
    paused = centre.orchestrator.run_task(del_task.id, execute=True)
    assert paused.status == TaskStatus.AWAITING_APPROVAL
    _, done = centre.approve_request(paused.approvals[0].id, approve=True)
    assert done is not None and done.status == TaskStatus.COMPLETED
    centre.close()

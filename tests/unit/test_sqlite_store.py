"""Unit tests for SQLite migrations, task persistence, approvals, receipts, and redaction."""

from __future__ import annotations

from pathlib import Path

from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.schemas.agents import AgentManifest, AgentStatus
from personal_ai.schemas.tasks import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEventRecord,
    ExecutionPlan,
    PlannedStep,
    StepStatus,
    TaskRecord,
    TaskStatus,
    TaskStepRecord,
)
from personal_ai.security.redaction import REDACTED


def test_sqlite_migrations_and_roundtrip(tmp_path: Path) -> None:
    db_file = tmp_path / "state.db"
    secret = "top-secret-token-xyz"
    store = SQLiteStore(db_file, secret_values=[secret])

    assert "001_initial_schema" in store.applied_migrations()

    manifest = AgentManifest(
        logical_id="computer-agent",
        runtime_id="runtime-computer-agent",
        display_name="Personal Computer Agent",
        role="computer",
        implemented=True,
        status=AgentStatus.ACTIVE,
        capabilities=["project_scaffolding"],
        permitted_tools=["create_directory"],
    )
    store.upsert_agent_manifest(manifest)
    loaded_manifests = store.list_agent_manifests()
    assert len(loaded_manifests) == 1
    assert loaded_manifests[0].logical_id == "computer-agent"

    step = TaskStepRecord(
        id="step-1",
        task_id="task-1",
        step_index=0,
        title="Create project directory",
        tool_name="create_directory",
        operation="mkdir",
        target_resource="TaskManager",
        arguments={"path": "TaskManager"},
        requires_approval=False,
        status=StepStatus.PLANNED,
    )
    plan = ExecutionPlan(
        plan_id="plan-1",
        command_text="Create TaskManager",
        intent_summary="Scaffold Python project",
        selected_agent_id="computer-agent",
        steps=[
            PlannedStep(
                step_id="step-1",
                step_index=0,
                title="Create project directory",
                agent_id="computer-agent",
                tool_name="create_directory",
                operation="mkdir",
                target_resource="TaskManager",
                arguments={"path": "TaskManager"},
            )
        ],
    )
    task = TaskRecord(
        id="task-1",
        command_text="Create TaskManager",
        status=TaskStatus.AWAITING_APPROVAL,
        selected_agent_id="computer-agent",
        plan=plan,
        trace_id="trace-1",
        steps=[step],
    )
    store.save_task(task)

    approval = ApprovalRequest(
        id="apr-1",
        task_id="task-1",
        step_id="step-1",
        action_type="mkdir",
        summary="Create directory TaskManager",
        preview_text="mkdir TaskManager",
        canonical_digest="abc123",
        requested_by_agent="computer-agent",
    )
    store.save_approval(approval)

    store.append_audit_event(
        AuditEventRecord(
            id="evt-1",
            trace_id="trace-1",
            task_id="task-1",
            actor_id="command-centre",
            event_type="TEST_AUDIT",
            decision="ALLOW",
            details={"authorization": f"Bearer {secret}", "note": f"raw {secret}"},
        )
    )
    store.close()

    reopened = SQLiteStore(db_file, secret_values=[secret])
    restored = reopened.get_task("task-1")
    assert restored is not None
    assert restored.status == TaskStatus.AWAITING_APPROVAL
    assert len(restored.steps) == 1
    assert len(restored.approvals) == 1
    assert restored.approvals[0].status == ApprovalStatus.PENDING

    audits = reopened.list_audit_events(task_id="task-1")
    assert len(audits) == 1
    assert audits[0].details["authorization"] == REDACTED
    assert secret not in audits[0].details["note"]
    reopened.close()


def test_sqlite_list_tasks_filters_status_in_sql_and_orders_descending(tmp_path: Path) -> None:
    import pytest

    store = SQLiteStore(tmp_path / "tasks.db")
    try:
        statuses = [
            ("task-01", "2026-12-01T00:01:00+00:00", TaskStatus.FAILED),
            ("task-02", "2026-12-01T00:02:00+00:00", TaskStatus.FAILED),
            ("task-03", "2026-12-01T00:03:00+00:00", TaskStatus.FAILED),
            ("task-04", "2026-12-01T00:04:00+00:00", TaskStatus.FAILED),
            ("task-05", "2026-12-01T00:05:00+00:00", TaskStatus.PLANNED),
            ("task-06", "2026-12-01T00:06:00+00:00", TaskStatus.AWAITING_APPROVAL),
            ("task-07", "2026-12-01T00:07:00+00:00", TaskStatus.COMPLETED),
            ("task-08", "2026-12-01T00:08:00+00:00", TaskStatus.COMPLETED),
            ("task-09", "2026-12-01T00:09:00+00:00", TaskStatus.COMPLETED),
            ("task-10", "2026-12-01T00:10:00+00:00", TaskStatus.COMPLETED),
            ("task-11", "2026-12-01T00:11:00+00:00", TaskStatus.COMPLETED),
        ]
        for tid, ts, st in statuses:
            store.save_task(
                TaskRecord(
                    id=tid,
                    command_text=f"cmd {tid}",
                    status=st,
                    selected_agent_id="computer-agent",
                    trace_id=f"trace-{tid}",
                    error_message=f"err {tid}" if st == TaskStatus.FAILED else None,
                    created_at=ts,
                    updated_at=ts,
                )
            )

        # Even with 5 newer completed tasks, limit=3 on status='failed' retrieves the 3 newest failed rows.
        failed = store.list_tasks(limit=3, status="failed")
        assert [t.id for t in failed] == ["task-04", "task-03", "task-02"]

        completed = store.list_tasks(limit=2, status="completed")
        assert [t.id for t in completed] == ["task-11", "task-10"]

        pending = store.list_tasks(limit=10, status="pending")
        assert [t.id for t in pending] == ["task-06", "task-05"]

        with pytest.raises(ValueError, match="Unsupported task status filter"):
            store.list_tasks(limit=5, status="invalid_status")
    finally:
        store.close()

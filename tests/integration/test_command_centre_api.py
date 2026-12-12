"""Integration tests for Command Centre API, operator auth, restart recovery, and approval security."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.llm.providers import MockModelProvider, ModelProvider
from personal_ai.schemas.tasks import (
    ApprovalStatus,
    ExecutionPlan,
    PlannedStep,
    StepStatus,
    TaskStatus,
)


def _make_settings(tmp_path: Path, *, db_name: str = "state.db") -> Settings:
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / db_name,
        allowed_workspaces=(tmp_path / "workspaces",),
        operator_token="test-operator-token-123456",
        operator_token_ephemeral=False,
        session_secret="test-session-secret-123456",
        security_mode="mock",
        model_provider="mock",
    )


def test_command_plan_restart_edit_invalidation_and_webpage_protection(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    centre = PersonalAICommandCentre(
        settings,
        app_launcher_override=lambda app, args: {"launched": True, "app": app, "args": args},
    )
    app = create_app(centre)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {settings.operator_token}"}

    # Health is public; state requires auth
    assert client.get("/api/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/api/state").status_code == 401

    # Submit a command requiring approval (launch Antigravity)
    res = client.post(
        "/api/commands",
        headers=headers,
        json={"command_text": "Open Antigravity", "execute": True},
    )
    assert res.status_code == 200
    task_data = res.json()["task"]
    task_id = task_data["id"]
    assert task_data["status"] == TaskStatus.AWAITING_APPROVAL.value
    assert len(task_data["approvals"]) == 1
    approval_id = task_data["approvals"][0]["id"]
    step_id = task_data["steps"][0]["id"]

    # Cross-origin webpage CANNOT approve a task
    evil_origin = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers={**headers, "Origin": "https://evil.example"},
        json={"approve": True},
    )
    assert evil_origin.status_code == 403

    # External referer CANNOT approve
    evil_ref = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers={**headers, "Referer": "https://evil.example/page.html"},
        json={"approve": True},
    )
    assert evil_ref.status_code == 403

    # An agent CANNOT approve its own action
    agent_self = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers={
            **headers,
            "X-PersonalAI-Actor": "computer-agent",
            "X-PersonalAI-Actor-Type": "agent",
        },
        json={"approve": True},
    )
    assert agent_self.status_code == 403

    # Simulate process restart: close centre, re-instantiate from same SQLite DB
    centre.close()
    restarted_centre = PersonalAICommandCentre(
        settings,
        app_launcher_override=lambda app, args: {"launched": True, "app": app, "args": args},
    )
    restarted_client = TestClient(create_app(restarted_centre))

    state_res = restarted_client.get("/api/state", headers=headers)
    assert state_res.status_code == 200
    state_json = state_res.json()
    assert len(state_json["pending_approvals"]) == 1
    assert state_json["pending_approvals"][0]["id"] == approval_id

    # Verify all six specialized agents are active and implemented, while external live providers are unauthenticated
    agents_by_id = {a["logical_id"]: a for a in state_json["agents"]}
    for aid in ("computer-agent", "email-agent", "messaging-agent", "daily-agent", "knowledge-agent", "voice-agent"):
        assert agents_by_id[aid]["implemented"] is True
        assert agents_by_id[aid]["status"] == "active"

    # Editing step arguments invalidates existing pending approval
    edit_res = restarted_client.post(
        f"/api/tasks/{task_id}/steps/{step_id}/edit",
        headers=headers,
        json={"arguments": {"app": "code", "workspace_rel_path": "."}},
    )
    assert edit_res.status_code == 200
    edited_task = edit_res.json()["task"]
    assert edited_task["approvals"][0]["status"] == ApprovalStatus.INVALIDATED.value

    # Re-trying the invalidated approval does not authorize execution; resume requests fresh approval
    resume_res = restarted_client.post(f"/api/tasks/{task_id}/resume", headers=headers)
    assert resume_res.status_code == 200
    resumed_task = resume_res.json()["task"]
    assert resumed_task["status"] == TaskStatus.AWAITING_APPROVAL.value
    new_approval_id = resumed_task["approvals"][-1]["id"]
    assert new_approval_id != approval_id

    # Genuine operator approves new request -> completes cleanly
    approve_res = restarted_client.post(
        f"/api/approvals/{new_approval_id}/decide",
        headers=headers,
        json={"approve": True},
    )
    assert approve_res.status_code == 200
    final_task = approve_res.json()["task"]
    assert final_task["status"] == TaskStatus.COMPLETED.value

    restarted_centre.close()


def test_task_routing_intent_validation_and_http_task_history_endpoint(tmp_path: Path) -> None:
    """Verify unmatched routing refusal, post-step intent validation, and GET /api/tasks."""
    ws = tmp_path / "workspaces"
    ws.mkdir()
    secret_val = "op-api-secret-value-xyz"
    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "intel.db",
        allowed_workspaces=(ws,),
        operator_token=secret_val,
        operator_token_ephemeral=False,
        session_secret="session-secret-intel-1234",
        security_mode="mock",
        model_provider="mock",
    )
    centre = PersonalAICommandCentre(settings)
    client = TestClient(create_app(centre))
    headers = {"Authorization": f"Bearer {secret_val}"}

    try:
        # 1. Unknown requests must NOT map to list_workspace or complete
        unknown_plan = centre.model_manager.plan_command("What is the weather in Tokyo?")
        assert unknown_plan.steps == []
        assert unknown_plan.matched_intent is False
        assert unknown_plan.routing_mode == "unmatched"

        unknown_task = centre.submit_command("What is the weather in Tokyo?", execute=True)
        assert unknown_task.status == TaskStatus.FAILED
        assert unknown_task.steps == []
        assert "did not match" in (unknown_task.error_message or "").lower()

        # Greetings submitted directly as execution commands refuse rather than running list_workspace
        greet_task = centre.submit_command("hello", execute=True)
        assert greet_task.status == TaskStatus.FAILED
        assert greet_task.steps == []

        # 2. Actual workspace-listing requests still work end-to-end
        (ws / "demo.txt").write_text("ok", encoding="utf-8")
        list_task = centre.submit_command(
            "List the files and folders in my authorized workspace.", execute=True
        )
        assert list_task.status == TaskStatus.COMPLETED
        assert len(list_task.steps) == 1
        assert list_task.steps[0].tool_name == "list_workspace"

        # 3. Synthetic unmatched plan with an attached tool cannot execute
        forged_unmatched = ExecutionPlan(
            plan_id="plan-forged-unmatched",
            command_text="Do something unsupported",
            intent_summary="unmatched",
            selected_agent_id="computer-agent",
            matched_intent=False,
            routing_mode="unmatched",
            steps=[
                PlannedStep(
                    step_id="step-unm-1",
                    step_index=0,
                    title="List workspace",
                    agent_id="computer-agent",
                    tool_name="list_workspace",
                    operation="read",
                    target_resource=".",
                    arguments={"path": "."},
                )
            ],
        )
        forged_task = centre.task_manager.create_task(
            command_text="Do something unsupported", plan=forged_unmatched
        )
        res_forged = centre.orchestrator.run_task(forged_task.id, execute=True)
        assert res_forged.status == TaskStatus.FAILED
        assert res_forged.steps[0].status == StepStatus.PLANNED
        assert res_forged.steps[0].output is None

        # 4. Misaligned LLM plan choosing list_workspace for unrelated request fails pre-execution AND post-execution
        class MisroutingProvider(ModelProvider):
            provider_name = "misrouting"

            def health(self):
                return {"provider": self.provider_name, "available": True}

            def generate_plan(self, command_text: str, *, allowed_workspaces, allowed_apps):
                return ExecutionPlan(
                    plan_id="plan-misroute",
                    command_text=command_text,
                    intent_summary="Wrong tool",
                    selected_agent_id="computer-agent",
                    steps=[
                        PlannedStep(
                            step_id="step-wrong",
                            step_index=0,
                            title="List workspace",
                            agent_id="computer-agent",
                            tool_name="list_workspace",
                            operation="read",
                            target_resource=".",
                            arguments={"path": "."},
                        )
                    ],
                )

            def summarize_execution(self, command_text: str, outcomes):
                return MockModelProvider().summarize_execution(command_text, outcomes)

        bad_settings = settings.model_copy(update={"db_path": tmp_path / "intel2.db"})
        bad_centre = PersonalAICommandCentre(bad_settings, model_provider=MisroutingProvider())
        try:
            mis_task = bad_centre.submit_command("Show me my five failed tasks", execute=True)
            assert mis_task.status == TaskStatus.FAILED
            assert "does not fulfill" in (mis_task.error_message or "").lower() or "does not query" in (
                mis_task.error_message or ""
            ).lower()
            assert mis_task.steps[0].output is None

            # Direct _node_summarize check: even if list_workspace executed & succeeded on disk,
            # _node_summarize MUST NOT mark the unrelated task as COMPLETED.
            already_ran_plan = ExecutionPlan(
                plan_id="plan-ran",
                command_text="Show me my five failed tasks",
                intent_summary="Wrongly ran list_workspace",
                selected_agent_id="computer-agent",
                steps=[
                    PlannedStep(
                        step_id="step-ran-1",
                        step_index=0,
                        title="List workspace",
                        agent_id="computer-agent",
                        tool_name="list_workspace",
                        operation="read",
                        target_resource=".",
                        arguments={"path": "."},
                    )
                ],
            )
            ran_task = bad_centre.task_manager.create_task(
                command_text="Show me my five failed tasks", plan=already_ran_plan
            )
            bad_centre.task_manager.update_step(
                ran_task.id,
                "step-ran-1",
                status=StepStatus.COMPLETED,
                output={"entries": ["demo.txt"]},
                verification={"entry_count": 1},
            )
            bad_centre.orchestrator._node_summarize({"task_id": ran_task.id, "execute": True})
            checked = bad_centre.task_manager.get_task(ran_task.id)
            assert checked is not None
            assert checked.steps[0].status == StepStatus.COMPLETED
            assert checked.status == TaskStatus.FAILED
            assert "not fulfilled" in (checked.summary or "").lower()
        finally:
            bad_centre.close()

        # 5. HTTP GET /api/tasks auth, filtering, limit, include_audit, and zero secret exposure
        assert client.get("/api/tasks").status_code == 401
        assert client.get("/api/tasks", headers={"Authorization": "Bearer wrong"}).status_code == 401

        r_failed = client.get(
            "/api/tasks",
            params={"status": "failed", "limit": 2, "include_audit": True},
            headers=headers,
        )
        assert r_failed.status_code == 200
        payload = r_failed.json()
        assert payload["count"] == 2
        assert all(t["status"] == "failed" for t in payload["tasks"])
        assert all("trace_id" in t and "error_message" in t and "audit_events" in t for t in payload["tasks"])
        assert secret_val not in r_failed.text

        r_completed = client.get("/api/tasks", params={"status": "completed", "limit": 5}, headers=headers)
        assert r_completed.status_code == 200
        assert r_completed.json()["count"] == 1
        assert r_completed.json()["tasks"][0]["id"] == list_task.id

        assert client.get("/api/tasks", params={"limit": 101}, headers=headers).status_code == 422
        assert client.get("/api/tasks", params={"status": "bogus"}, headers=headers).status_code == 400
        # Existing GET /api/tasks/{task_id} behavior preserved
        assert client.get(f"/api/tasks/{list_task.id}", headers=headers).status_code == 200
    finally:
        centre.close()

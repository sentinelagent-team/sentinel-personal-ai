"""End-to-end Computer Agent MVP, Ollama provider adapter, and cancellation tests."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.llm.providers import OllamaModelProvider
from personal_ai.integrations.sentinelagent.client import MockSentinelAgentClient
from personal_ai.schemas.tasks import StepStatus, TaskStatus


def test_computer_agent_creates_taskmanager_project_and_runs_tests_end_to_end(tmp_path: Path) -> None:
    ws = (tmp_path / "workspaces").resolve()
    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "state.db",
        allowed_workspaces=(ws,),
        operator_token="tok-1234567890",
        security_mode="mock",
        model_provider="mock",
    )
    sec = MockSentinelAgentClient()
    centre = PersonalAICommandCentre(settings, security_client=sec)

    task = centre.submit_command(
        "Create a Python project named TaskManager, create the required project structure, "
        "write the initial application files, and run the tests and show me the result.",
        execute=True,
    )

    assert task.status == TaskStatus.COMPLETED
    assert len(task.steps) == 7
    assert all(s.status == StepStatus.COMPLETED for s in task.steps)
    assert (ws / "TaskManager" / "src" / "taskmanager" / "manager.py").is_file()
    assert (ws / "TaskManager" / "tests" / "test_taskmanager.py").is_file()

    test_step = task.steps[-1]
    assert test_step.tool_name == "run_tests"
    assert test_step.verification is not None
    assert test_step.verification["pytest_exit_code"] == 0
    assert "1 passed" in test_step.output["stdout"]

    # SentinelAgent recorded outcomes for every step
    assert len(sec.outcomes) == 7
    # Audit events present without exposing operator secret
    events = centre.audit.list_events(task_id=task.id)
    assert len(events) >= 5
    serialized = json.dumps([e.model_dump() for e in events])
    assert settings.operator_token not in serialized

    # Re-running idempotently does not fail and skips re-applying side effects cleanly
    resumed = centre.resume_task(task.id)
    assert resumed.status == TaskStatus.COMPLETED
    centre.close()


def test_task_cancellation_stops_pending_approval_workflow(tmp_path: Path) -> None:
    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "state.db",
        allowed_workspaces=(tmp_path / "workspaces",),
        operator_token="tok-1234567890",
    )
    centre = PersonalAICommandCentre(settings)
    task = centre.submit_command("Open Antigravity", execute=True)
    assert task.status == TaskStatus.AWAITING_APPROVAL

    cancelled = centre.cancel_task(task.id)
    assert cancelled.status == TaskStatus.CANCELLED
    assert cancelled.cancel_requested is True
    assert all(s.status == StepStatus.CANCELLED for s in cancelled.steps)
    centre.close()


def test_ollama_provider_structured_plan_with_mock_transport(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:3b-instruct"}]})
        if request.url.path == "/api/chat":
            plan_json = json.dumps(
                {
                    "intent_summary": "List workspace files",
                    "selected_agent_id": "computer-agent",
                    "steps": [
                        {
                            "step_id": "s-1",
                            "step_index": 0,
                            "title": "List files",
                            "agent_id": "computer-agent",
                            "tool_name": "list_workspace",
                            "operation": "read",
                            "target_resource": ".",
                            "arguments": {"path": "."},
                            "requires_approval": False,
                        }
                    ],
                }
            )
            return httpx.Response(200, json={"message": {"content": plan_json}})
        return httpx.Response(404)

    provider = OllamaModelProvider(transport=httpx.MockTransport(handler))
    assert provider.health()["available"] is True
    plan = provider.generate_plan(
        "List workspace",
        allowed_workspaces=(str(tmp_path),),
        allowed_apps=("code",),
    )
    assert plan.selected_agent_id == "computer-agent"
    assert len(plan.steps) == 1
    assert plan.steps[0].tool_name == "list_workspace"
    provider.close()

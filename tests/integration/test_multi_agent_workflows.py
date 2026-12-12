"""Multi-agent orchestration, approval-loop regression, toggle, and live HTTP SentinelAgent tests."""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.schemas.tasks import ApprovalStatus, StepStatus, TaskStatus

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

ALL_RUNTIME_SECRETS = {
    "runtime-command-centre": "live-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "live-ca-secret-0123456789abcdef",
    "runtime-email-agent": "live-em-secret-0123456789abcdef",
    "runtime-messaging-agent": "live-ms-secret-0123456789abcdef",
    "runtime-daily-agent": "live-da-secret-0123456789abcdef",
    "runtime-knowledge-agent": "live-kb-secret-0123456789abcdef",
    "runtime-voice-agent": "live-vc-secret-0123456789abcdef",
    "runtime-executor": "live-ex-secret-0123456789abcdef",
}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _spawn_sentinelagent(
    state_dir: Path, port: int, *, operator_pub_keys: dict[str, str] | None = None
) -> tuple[subprocess.Popen[str], str]:
    env = os.environ.copy()
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["SENTINEL_API_TOKEN"] = "live-reader-tok"
    env["SENTINEL_ADMIN_TOKEN"] = "live-admin-tok"
    env["SENTINEL_REQUIRE_AUTH"] = "true"
    env["SENTINEL_RUNTIME_SECRETS_JSON"] = json.dumps(ALL_RUNTIME_SECRETS)
    if operator_pub_keys is not None:
        env["SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"] = json.dumps(operator_pub_keys)
    env["SENTINEL_EXTERNAL_GRANT_TTL_SECONDS"] = "30.0"

    proc = subprocess.Popen(
        [
            str(SENTINELAGENT_PYTHON),
            str(SENTINELAGENT_SCRIPT),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--state-dir",
            str(state_dir),
            "--config",
            str(SENTINELAGENT_AGENTS_CFG),
            "--no-coordination-db",
            "--batch-size",
            "1",
        ],
        cwd=str(SENTINELAGENT_REPO),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 12.0
    client = httpx.Client(trust_env=False, timeout=1.0)
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"SentinelAgent exited early ({proc.returncode}): {out}")
            try:
                r = client.get(f"{base_url}/health")
                if r.status_code == 200 and r.json().get("status") == "ok":
                    return proc, base_url
            except httpx.RequestError:
                time.sleep(0.15)
        raise TimeoutError("SentinelAgent did not become healthy in time")
    finally:
        client.close()


def _stop_sentinelagent(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def test_compound_multi_agent_report_email_reminder_workflow(tmp_path: Path) -> None:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir()
    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "multi.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="multi-op-token-1234",
        security_mode="mock",
        model_provider="mock",
    )
    centre = PersonalAICommandCentre(settings)
    centre.knowledge_store.import_text(
        title="Sentinel Project Architecture",
        content="SentinelAgent enforces Ed25519 grants while LangGraph coordinates six specialized agents.",
        collection="project",
        tags=["architecture"],
    )

    cmd = "Prepare a report from my project documents, email it to professor@university.example, and remind me tomorrow to follow up"
    paused = centre.submit_command(cmd, execute=True)

    # Steps 1-3 execute immediately; Step 4 (email_send) gates on approval; Step 5 waits behind Step 4
    assert paused.status == TaskStatus.AWAITING_APPROVAL
    assert paused.steps[0].agent_id == "knowledge-agent"
    assert paused.steps[0].status == StepStatus.COMPLETED
    assert paused.steps[1].agent_id == "computer-agent"
    assert paused.steps[1].status == StepStatus.COMPLETED
    assert (ws / "reports" / "project_report.md").is_file()
    assert paused.steps[2].agent_id == "email-agent"
    assert paused.steps[2].status == StepStatus.COMPLETED
    assert paused.steps[3].agent_id == "email-agent"
    assert paused.steps[3].status == StepStatus.AWAITING_APPROVAL
    assert paused.steps[4].agent_id == "daily-agent"
    assert paused.steps[4].status == StepStatus.PLANNED
    assert len(paused.approvals) == 1

    # Resuming before approval must NOT create duplicate approval cards
    recheck = centre.resume_task(paused.id)
    assert len(recheck.approvals) == 1

    # Approve email_send -> completes Step 4 (email_send) and Step 5 (daily_create_reminder)
    decided, final = centre.approve_request(paused.approvals[0].id, approve=True)
    assert decided.status == ApprovalStatus.APPROVED
    assert final is not None and final.status == TaskStatus.COMPLETED
    assert all(s.status == StepStatus.COMPLETED for s in final.steps)
    assert len(centre.daily_store.list_reminders()) == 1

    # Approval audit event carries the original task trace_id
    events = centre.audit.list_events(trace_id=final.trace_id)
    decided_ev = [e for e in events if e.event_type == "APPROVAL_DECIDED"]
    assert len(decided_ev) == 1
    assert decided_ev[0].details.get("source") == "operator-ui"
    centre.close()


def test_approval_deduplication_double_click_race_and_agent_toggle(tmp_path: Path) -> None:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir()
    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "race.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="race-op-token-1234",
        security_mode="mock",
        model_provider="mock",
    )
    centre = PersonalAICommandCentre(settings)
    client = TestClient(create_app(centre))
    headers = {"Authorization": f"Bearer {settings.operator_token}"}

    # Agent toggle disables daily-agent cleanly and blocks execution fail-closed
    t_off = client.post("/api/agents/daily-agent/toggle", headers=headers, json={"enabled": False})
    assert t_off.status_code == 200
    assert t_off.json()["agent"]["status"] == "disabled"
    blocked = centre.submit_command("Give me daily briefing", execute=True)
    assert blocked.status == TaskStatus.FAILED
    t_on = client.post("/api/agents/daily-agent/toggle", headers=headers, json={"enabled": True})
    assert t_on.status_code == 200
    assert t_on.json()["agent"]["status"] == "active"

    # Double resume + concurrent approval clicks on folder creation
    task = centre.submit_command("Create folder named NoLoopDemo", execute=True)
    assert task.status == TaskStatus.AWAITING_APPROVAL
    assert len(task.approvals) == 1
    app_id = task.approvals[0].id

    centre.resume_task(task.id)
    centre.resume_task(task.id)
    assert len(centre.task_manager.get_task(task.id).approvals) == 1  # type: ignore[union-attr]

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(centre.approve_request, app_id, approve=True)
        f2 = pool.submit(centre.approve_request, app_id, approve=True)
        r1 = f1.result()
        r2 = f2.result()

    assert (ws / "NoLoopDemo").is_dir()
    final = centre.task_manager.get_task(task.id)
    assert final is not None and final.status == TaskStatus.COMPLETED
    assert len(final.approvals) == 1
    assert r1[0].status == ApprovalStatus.APPROVED
    assert r2[0].status == ApprovalStatus.APPROVED
    centre.close()


def test_live_http_sentinelagent_all_agents_and_livegrantdemo(tmp_path: Path) -> None:
    if not SENTINELAGENT_PYTHON.exists():
        pytest.skip("sentinelagent virtualenv unavailable")

    op_priv = Ed25519PrivateKey.generate()
    op_priv_b64 = base64.b64encode(op_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode("ascii")
    op_pub_b64 = base64.b64encode(op_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")
    port = _free_port()
    state_dir = tmp_path / "sentinel-state"
    proc, base_url = _spawn_sentinelagent(
        state_dir, port, operator_pub_keys={"operator-key-1": op_pub_b64}
    )
    try:
        ws = (tmp_path / "workspaces").resolve()
        ws.mkdir()
        settings = Settings(
            base_dir=tmp_path,
            db_path=tmp_path / "live_all.db",
            secrets_vault_path=tmp_path / "vault.json",
            allowed_workspaces=(ws,),
            operator_token="live-op-token-1234",
            operator_private_key_b64=op_priv_b64,
            security_mode="http",
            sentinel_base_url=base_url,
            sentinel_api_token="live-reader-tok",
            sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
            model_provider="mock",
        )
        centre = PersonalAICommandCentre(settings)
        centre.knowledge_store.import_text(
            title="Live Milestone Note",
            content="All six Personal AI agents route live actions through SentinelAgent.",
            collection="live",
        )

        # Fresh disposable LiveGrantDemo folder creation over live SentinelAgent HTTP
        folder_task = centre.submit_command("Create a folder named LiveGrantDemo", execute=True)
        assert folder_task.status == TaskStatus.AWAITING_APPROVAL
        _, done_folder = centre.approve_request(folder_task.approvals[0].id, approve=True)
        assert done_folder is not None and done_folder.status == TaskStatus.COMPLETED
        assert (ws / "LiveGrantDemo").is_dir()

        # Verify trace_id exists in SentinelAgent SQLite audit too
        with httpx.Client(trust_env=False, timeout=3.0) as hc:
            resp = hc.get(
                f"{base_url}/api/audit",
                headers={"Authorization": "Bearer live-reader-tok"},
            )
            assert resp.status_code == 200
            trail = resp.json().get("audit_trail", [])
            assert any(e.get("trace_id") == done_folder.trace_id for e in trail)

        # Verify Knowledge, Email summarize, Messaging list, Daily briefing, Voice TTS all succeed over live SentinelAgent
        for prompt in (
            "Search knowledge for Live Milestone Note",
            "Summarize my email inbox",
            "List messaging conversations",
            "Give me daily briefing",
            "Speak voice ready",
        ):
            t = centre.submit_command(prompt, execute=True)
            assert t.status == TaskStatus.COMPLETED, f"Prompt failed: {prompt} -> {t.error_message}"

        centre.close()
    finally:
        _stop_sentinelagent(proc)

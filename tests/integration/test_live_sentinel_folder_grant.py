"""Live loopback HTTP integration test: Sentinel Personal AI <-> real SentinelAgent process."""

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
from personal_ai.integrations.sentinelagent.client import SecurityServiceUnavailableError
from personal_ai.schemas.tasks import ApprovalStatus, TaskStatus

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

RUNTIME_SECRETS = {
    "runtime-command-centre": "live-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "live-ca-secret-0123456789abcdef",
    "runtime-executor": "live-ex-secret-0123456789abcdef",
}
READER_TOKEN = "live-sentinel-reader-token-987654"
ADMIN_TOKEN = "live-sentinel-admin-token-987654"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _spawn_sentinelagent(
    state_dir: Path, port: int, *, operator_pub_keys: dict[str, str] | None = None
) -> tuple[subprocess.Popen[str], str]:
    env = os.environ.copy()
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["SENTINEL_API_TOKEN"] = READER_TOKEN
    env["SENTINEL_ADMIN_TOKEN"] = ADMIN_TOKEN
    env["SENTINEL_REQUIRE_AUTH"] = "true"
    env["SENTINEL_RUNTIME_SECRETS_JSON"] = json.dumps(RUNTIME_SECRETS)
    if operator_pub_keys is not None:
        env["SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"] = json.dumps(operator_pub_keys)
    env["SENTINEL_EXTERNAL_GRANT_TTL_SECONDS"] = "30.0"

    state_dir.mkdir(parents=True, exist_ok=True)
    log_path = state_dir / "sentinelagent.log"
    log_file = log_path.open("w", encoding="utf-8")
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
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )
    log_file.close()
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 12.0
    client = httpx.Client(trust_env=False, timeout=1.0)
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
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


def _fetch_sentinel_audit(base_url: str) -> list[dict]:
    with httpx.Client(
        trust_env=False,
        headers={"Authorization": f"Bearer {READER_TOKEN}"},
        timeout=2.0,
    ) as client:
        resp = client.get(f"{base_url}/api/audit")
        resp.raise_for_status()
        return resp.json().get("audit_trail", [])


@pytest.mark.skipif(
    not (SENTINELAGENT_PYTHON.is_file() and SENTINELAGENT_SCRIPT.is_file()),
    reason="Sibling sentinelagent runtime environment not present",
)
def test_live_http_folder_creation_audit_edit_outage_and_reconciliation(tmp_path: Path) -> None:
    sentinel_state = tmp_path / "sentinel-state"
    pai_ws = (tmp_path / "workspaces").resolve()
    pai_ws.mkdir(parents=True, exist_ok=True)
    op_priv = Ed25519PrivateKey.generate()
    op_priv_b64 = base64.b64encode(op_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode("ascii")
    op_pub_b64 = base64.b64encode(op_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")
    port = _free_port()
    proc, sentinel_url = _spawn_sentinelagent(
        sentinel_state, port, operator_pub_keys={"operator-key-1": op_pub_b64}
    )

    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "personal_ai.db",
        allowed_workspaces=(pai_ws,),
        operator_token="pai-operator-token-live-012345",
        operator_token_ephemeral=False,
        session_secret="pai-session-secret-live-012345",
        operator_private_key_b64=op_priv_b64,
        security_mode="http",
        sentinel_base_url=sentinel_url,
        sentinel_api_token=READER_TOKEN,
        sentinel_runtime_secrets=RUNTIME_SECRETS,
        model_provider="mock",
    )
    centre = PersonalAICommandCentre(settings)
    client = TestClient(create_app(centre))
    op_headers = {"Authorization": f"Bearer {settings.operator_token}"}

    try:
        # 1. Integration health reflects live v1 capabilities over HTTP
        state_resp = client.get("/api/state", headers=op_headers)
        assert state_resp.status_code == 200
        sa_info = state_resp.json()["integrations"]["sentinelagent"]
        assert sa_info["mode"] == "http"
        assert sa_info["health"]["healthy"] is True
        assert sa_info["capabilities"]["supports_v1_actions"] is True

        # Exercise the project planner's locally optional mkdir against live mandatory approval.
        plan = centre.model_manager.plan_command("Create a Python project named TaskManager")
        first = plan.steps[0]
        assert first.tool_name == "create_directory" and not first.requires_approval
        plan = plan.model_copy(update={"steps": [first]})
        project = centre.task_manager.create_task(command_text="TaskManager", plan=plan)
        project = centre.resume_task(project.id)
        approval = project.approvals[0]
        assert not (pai_ws / "TaskManager").exists()
        assert len(centre.resume_task(project.id).approvals) == 1
        with ThreadPoolExecutor(max_workers=2) as pool:
            retries = [pool.submit(centre.approve_request, approval.id, approve=True) for _ in range(2)]
            finished = retries[0].result()[1]
            assert retries[1].result()[1].status == TaskStatus.COMPLETED
        assert finished.status == TaskStatus.COMPLETED
        assert (pai_ws / "TaskManager").is_dir()
        centre.approve_request(approval.id, approve=True)
        assert len(centre.resume_task(project.id).approvals) == 1
        decisions = [e for e in centre.audit.list_events(task_id=project.id)
                     if e.event_type == "APPROVAL_DECIDED"]
        assert [e.trace_id for e in decisions] == [project.trace_id]
        rows = [e for e in _fetch_sentinel_audit(sentinel_url)
                if e.get("trace_id") == project.trace_id]
        for event in ("EXTERNAL_GRANT_REDEMPTION", "EXTERNAL_ACTION_OUTCOME"):
            assert sum(e["event_type"] == event for e in rows) == 1

        # 2. Submit folder creation command -> MUST pause awaiting operator approval
        cmd_resp = client.post(
            "/api/commands",
            headers=op_headers,
            json={"command_text": "Create a folder named LiveGrantDemo", "execute": True},
        )
        assert cmd_resp.status_code == 200
        task = cmd_resp.json()["task"]
        task_id = task["id"]
        trace_id = task["trace_id"]
        assert task["status"] == TaskStatus.AWAITING_APPROVAL.value
        assert len(task["approvals"]) == 1
        apr = task["approvals"][0]
        expected_dest = str((pai_ws / "LiveGrantDemo").resolve())
        assert expected_dest in apr["preview_text"]
        assert trace_id in apr["preview_text"]
        # Folder must NOT exist before approval
        assert not (pai_ws / "LiveGrantDemo").exists()

        # 3. Non-operator / cross-origin webpage cannot approve
        assert (
            client.post(
                f"/api/approvals/{apr['id']}/decide",
                headers={**op_headers, "Origin": "https://evil.example"},
                json={"approve": True},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/approvals/{apr['id']}/decide",
                headers={
                    **op_headers,
                    "X-PersonalAI-Actor": "computer-agent",
                    "X-PersonalAI-Actor-Type": "agent",
                },
                json={"approve": True},
            ).status_code
            == 403
        )
        assert not (pai_ws / "LiveGrantDemo").exists()

        # 4. Edit destination path -> invalidates old approval, restores after re-edit
        step_id = task["steps"][0]["id"]
        edit_res = client.post(
            f"/api/tasks/{task_id}/steps/{step_id}/edit",
            headers=op_headers,
            json={"arguments": {"path": "TempRenamedDir", "exist_ok": False}},
        )
        assert edit_res.status_code == 200
        assert edit_res.json()["task"]["approvals"][0]["status"] == ApprovalStatus.INVALIDATED.value
        # Restore target name to LiveGrantDemo and resume to create fresh approval
        client.post(
            f"/api/tasks/{task_id}/steps/{step_id}/edit",
            headers=op_headers,
            json={"arguments": {"path": "LiveGrantDemo", "exist_ok": False}},
        )
        resumed_plan = client.post(f"/api/tasks/{task_id}/resume", headers=op_headers).json()["task"]
        fresh_apr_id = resumed_plan["approvals"][-1]["id"]
        assert fresh_apr_id != apr["id"]
        assert not (pai_ws / "LiveGrantDemo").exists()

        # 5. Operator approves -> SentinelAgent issues + redeems grant -> creates folder once
        approve_resp = client.post(
            f"/api/approvals/{fresh_apr_id}/decide",
            headers=op_headers,
            json={"approve": True},
        )
        assert approve_resp.status_code == 200
        completed_task = approve_resp.json()["task"]
        assert completed_task["status"] == TaskStatus.COMPLETED.value, completed_task
        assert (pai_ws / "LiveGrantDemo").is_dir()

        # 6. Verify matching trace_id in BOTH Personal AI & SentinelAgent audit logs with no secrets
        pai_audits = centre.audit.list_events(task_id=task_id)
        assert any(e.trace_id == trace_id for e in pai_audits)

        sentinel_audits = _fetch_sentinel_audit(sentinel_url)
        matching = [r for r in sentinel_audits if r.get("trace_id") == trace_id]
        event_types = {r["event_type"] for r in matching}
        assert {
            "EXTERNAL_MESSAGE_DELIVERY",
            "EXTERNAL_ACTION_AUTHORIZATION",
            "EXTERNAL_GRANT_REDEMPTION",
            "EXTERNAL_ACTION_OUTCOME",
        } <= event_types
        outcome_rows = [r for r in matching if r["event_type"] == "EXTERNAL_ACTION_OUTCOME"]
        assert outcome_rows[0]["runtime_id"] == "runtime-computer-agent"
        assert outcome_rows[0]["tool_id"] == "create_directory"
        assert outcome_rows[0]["outcome"] == "succeeded"

        dumped_sentinel = json.dumps(matching)
        for secret_val in (
            *RUNTIME_SECRETS.values(),
            READER_TOKEN,
            ADMIN_TOKEN,
            settings.operator_token,
        ):
            assert secret_val not in dumped_sentinel
            assert secret_val not in json.dumps([a.model_dump() for a in pai_audits])

        # 7. Refusing an existing destination without claiming newly created
        dup_resp = client.post(
            "/api/commands",
            headers=op_headers,
            json={"command_text": "Create a folder named LiveGrantDemo", "execute": True},
        )
        assert dup_resp.status_code == 200
        dup_task = dup_resp.json()["task"]
        assert dup_task["status"] == TaskStatus.FAILED.value
        assert "already exists" in (dup_task["error_message"] or "").lower()

        # 8. Out-of-workspace path fails cleanly with zero disk effects
        oob_resp = client.post(
            "/api/commands",
            headers=op_headers,
            json={"command_text": "Create a folder named ../OutsideBlocked", "execute": True},
        )
        assert oob_resp.status_code == 200
        assert oob_resp.json()["task"]["status"] == TaskStatus.FAILED.value
        assert not (tmp_path / "OutsideBlocked").exists()

        # 9. Outcome reporting failure -> local folder created, task PARTIAL, reconcile succeeds without repeating
        orig_record = centre.security_client.record_outcome
        fail_once = {"flag": True}

        def flaky_record_outcome(rec):
            if fail_once["flag"]:
                fail_once["flag"] = False
                raise SecurityServiceUnavailableError("simulated post-create outage")
            return orig_record(rec)

        centre.security_client.record_outcome = flaky_record_outcome  # type: ignore[method-assign]
        rec_cmd = client.post(
            "/api/commands",
            headers=op_headers,
            json={"command_text": "Create a folder named ReconcileDemo", "execute": True},
        ).json()["task"]
        rec_apr_id = rec_cmd["approvals"][0]["id"]
        partial_res = client.post(
            f"/api/approvals/{rec_apr_id}/decide",
            headers=op_headers,
            json={"approve": True},
        ).json()["task"]
        assert partial_res["status"] == TaskStatus.PARTIAL.value
        assert (pai_ws / "ReconcileDemo").is_dir()

        rec_out = client.post("/api/outcomes/reconcile", headers=op_headers)
        assert rec_out.status_code == 200
        assert rec_out.json() == {"reconciled": 1, "failed": 0, "remaining": 0}
        refreshed = client.get(f"/api/tasks/{rec_cmd['id']}", headers=op_headers).json()["task"]
        assert refreshed["status"] == TaskStatus.COMPLETED.value

        reconcile_audits = [
            r for r in _fetch_sentinel_audit(sentinel_url) if r.get("trace_id") == rec_cmd["trace_id"]
        ]
        assert any(r["event_type"] == "EXTERNAL_ACTION_OUTCOME" for r in reconcile_audits)

        # 10. Stopping SentinelAgent before redemption prevents folder creation (fail closed)
        stop_cmd = client.post(
            "/api/commands",
            headers=op_headers,
            json={"command_text": "Create a folder named StoppedSentinelDir", "execute": True},
        ).json()["task"]
        stop_apr_id = stop_cmd["approvals"][0]["id"]
        assert not (pai_ws / "StoppedSentinelDir").exists()

        # Intercept authorize_action so we terminate SentinelAgent AFTER grant issuance
        # and right BEFORE redeem_grant runs!
        orig_authorize = centre.security_client.authorize_action

        def authorize_then_kill(intent):
            resp = orig_authorize(intent)
            _stop_sentinelagent(proc)
            return resp

        centre.security_client.authorize_action = authorize_then_kill  # type: ignore[method-assign]

        stopped_res = client.post(
            f"/api/approvals/{stop_apr_id}/decide",
            headers=op_headers,
            json={"approve": True},
        ).json()["task"]
        assert stopped_res["status"] == TaskStatus.FAILED.value
        assert not (pai_ws / "StoppedSentinelDir").exists()
    finally:
        centre.close()
        _stop_sentinelagent(proc)

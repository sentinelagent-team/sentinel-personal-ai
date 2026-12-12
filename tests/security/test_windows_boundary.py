"""Security boundary tests for Windows path validation, junctions, grants, and SentinelAgent fail-closed behavior."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.computer.executor import (
    WorkspaceBoundaryError,
    build_sanitized_subprocess_env,
    validate_workspace_path,
)
from personal_ai.integrations.sentinelagent.client import MockSentinelAgentClient
from personal_ai.schemas.security import (
    ActionDecision,
    AuthorizeActionIntent,
    compute_canonical_digest,
)
from personal_ai.schemas.tasks import ExecutionPlan, PlannedStep, TaskStatus


def test_out_of_root_unc_and_ads_paths_blocked(tmp_path: Path) -> None:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir()

    for bad_path in (
        "../outside.txt",
        str((tmp_path / "outside.txt").resolve()),
        r"\\localhost\c$\Windows\win.ini",
        r"\\?\C:\Temp\x.txt",
        "notes.txt:hidden_stream",
        "C:relative.txt",
        "ok\x00evil",
    ):
        with pytest.raises(WorkspaceBoundaryError):
            validate_workspace_path(bad_path, (ws,))


def test_windows_junction_escape_is_blocked(tmp_path: Path, monkeypatch) -> None:
    ws = (tmp_path / "workspaces").resolve()
    outside = (tmp_path / "private_outside").resolve()
    ws.mkdir()
    outside.mkdir()
    secret_file = outside / "secret.txt"
    secret_file.write_text("DO_NOT_READ", encoding="utf-8")

    junction = ws / "escape_link"
    junction_created = False
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        junction_created = proc.returncode == 0 and junction.exists()

    else:
        junction.symlink_to(outside, target_is_directory=True)
        junction_created = True

    if not junction_created:
        # Sandboxed / non-elevated Windows runners can deny mklink; test exact reparse-point detection
        junction.mkdir()
        real_lstat = os.lstat

        class _FakeReparseStat:
            def __init__(self, orig) -> None:
                self.st_mode = orig.st_mode
                self.st_file_attributes = getattr(orig, "st_file_attributes", 0) | 0x0400

        def fake_lstat(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if os.path.abspath(path) == os.path.abspath(junction):
                return _FakeReparseStat(st)
            return st

        monkeypatch.setattr(os, "lstat", fake_lstat)

    with pytest.raises(WorkspaceBoundaryError):
        validate_workspace_path("escape_link/secret.txt", (ws,))

    # Also verify through full CommandCentre write attempt: zero unauthorized files created
    settings = Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "state.db",
        allowed_workspaces=(ws,),
        operator_token="tok-1234567890",
        security_mode="mock",
        model_provider="mock",
    )
    centre = PersonalAICommandCentre(settings)
    plan = ExecutionPlan(
        plan_id="p-junc",
        command_text="write via junction",
        intent_summary="attempt escape",
        selected_agent_id="computer-agent",
        steps=[
            PlannedStep(
                step_id="s1",
                step_index=0,
                title="Attempt junction write",
                agent_id="computer-agent",
                tool_name="write_file",
                operation="write",
                target_resource="escape_link/pwned.txt",
                arguments={"path": "escape_link/pwned.txt", "content": "pwned"},
            )
        ],
    )
    task = centre.task_manager.create_task(command_text="junction test", plan=plan)
    result = centre.orchestrator.run_task(task.id, execute=True)
    assert result.status == TaskStatus.FAILED
    assert not (outside / "pwned.txt").exists()
    centre.close()


def test_revoked_grant_unapproved_command_and_unavailable_sentinelagent_produce_zero_effects(
    tmp_path: Path,
) -> None:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir()
    target = ws / "protected.txt"
    target.write_text("important data", encoding="utf-8")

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

    # 1. Unavailable SentinelAgent fails closed with zero effects
    sec.simulate_outage = True
    outage_task = centre.submit_command("Create a Python project named BlockedApp", execute=True)
    assert outage_task.status == TaskStatus.FAILED
    assert not (ws / "BlockedApp").exists()
    sec.simulate_outage = False

    # 2. Unapproved destructive delete pauses AWAITING_APPROVAL and preserves file
    del_task = centre.submit_command("Delete file protected.txt", execute=True)
    assert del_task.status == TaskStatus.AWAITING_APPROVAL
    assert target.exists()

    # Reject deletion -> cancelled, file preserved
    apr_id = del_task.approvals[0].id
    _, after_reject = centre.approve_request(apr_id, approve=False)
    assert after_reject is not None
    assert after_reject.status == TaskStatus.CANCELLED
    assert target.exists()

    # 3. Direct executor check with revoked grant fails with zero effects
    args = {"path": "revoked.txt", "content": "should not exist"}
    digest = compute_canonical_digest(
        {"tool": "write_file", "operation": "write", "target": "revoked.txt", "arguments": args}
    )
    auth = sec.authorize_action(
        AuthorizeActionIntent(
            intent_id="i-rev",
            task_id="t-rev",
            trace_id="tr-rev",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="write_file",
            operation="write",
            resource="revoked.txt",
            argument_digest=digest,
            nonce="nonce-rev",
        )
    )
    assert auth.decision == ActionDecision.ALLOW
    assert auth.grant is not None
    sec.revoke_grant(auth.grant.grant_id)

    exec_res = centre.executor.execute_tool(
        tool_name="write_file",
        operation="write",
        target_resource="revoked.txt",
        arguments=args,
        grant=auth.grant,
        redeem_fn=lambda g, d: centre.permission_manager.redeem_grant(
            grant=g, actual_argument_digest=d
        ),
    )
    assert exec_res.success is False
    assert "grant_revoked" in (exec_res.error_message or "")
    assert not (ws / "revoked.txt").exists()
    centre.close()


def test_sanitized_subprocess_env_excludes_secrets(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PERSONAL_AI_OPERATOR_TOKEN", "secret-op-token")
    monkeypatch.setenv("PERSONAL_AI_GEMINI_API_KEY", "secret-gemini-key")
    monkeypatch.setenv("MY_CUSTOM_API_SECRET", "topsecret")

    env = build_sanitized_subprocess_env(tmp_path)
    assert "PERSONAL_AI_OPERATOR_TOKEN" not in env
    assert "PERSONAL_AI_GEMINI_API_KEY" not in env
    assert "MY_CUSTOM_API_SECRET" not in env

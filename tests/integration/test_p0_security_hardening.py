"""P0 Security Hardening E2E HTTP tests: Canonical Digest Consistency & Ed25519 Operator Proofs."""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import time
import wave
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
from personal_ai.integrations.computer.executor import resolve_step_paths_and_digest
from personal_ai.integrations.sentinelagent.client import SecurityServiceUnavailableError
from personal_ai.schemas.security import (
    ActionDecision,
    AuthorizeActionIntent,
    GrantRedeemRequest,
    compute_canonical_digest,
)
from personal_ai.schemas.tasks import (
    ApprovalStatus,
    ExecutionPlan,
    PlannedStep,
    TaskStatus,
)
from personal_ai.security.operator_signing import OperatorApprovalSigner

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

ALL_RUNTIME_SECRETS = {
    "runtime-command-centre": "p0-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "p0-ca-secret-0123456789abcdef",
    "runtime-email-agent": "p0-em-secret-0123456789abcdef",
    "runtime-messaging-agent": "p0-ms-secret-0123456789abcdef",
    "runtime-daily-agent": "p0-da-secret-0123456789abcdef",
    "runtime-knowledge-agent": "p0-kb-secret-0123456789abcdef",
    "runtime-voice-agent": "p0-vc-secret-0123456789abcdef",
    "runtime-executor": "p0-ex-secret-0123456789abcdef",
}
READER_TOK = "p0-live-reader-token"
ADMIN_TOK = "p0-live-admin-token"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _spawn_sentinel(state_dir: Path, port: int, pub_keys: dict[str, str], *, ttl: float = 30.0):
    env = os.environ.copy()
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["SENTINEL_API_TOKEN"] = READER_TOK
    env["SENTINEL_ADMIN_TOKEN"] = ADMIN_TOK
    env["SENTINEL_REQUIRE_AUTH"] = "true"
    env["SENTINEL_RUNTIME_SECRETS_JSON"] = json.dumps(ALL_RUNTIME_SECRETS)
    env["SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"] = json.dumps(pub_keys)
    env["SENTINEL_EXTERNAL_GRANT_TTL_SECONDS"] = str(ttl)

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
    hc = httpx.Client(trust_env=False, timeout=1.0)
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"SentinelAgent exited ({proc.returncode}): {out}")
            try:
                r = hc.get(f"{base_url}/health")
                if r.status_code == 200 and r.json().get("status") == "ok":
                    return proc, base_url
            except httpx.RequestError:
                time.sleep(0.15)
        raise TimeoutError("SentinelAgent timed out starting")
    finally:
        hc.close()


def _stop(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def _fresh_keys():
    priv = Ed25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    return priv_b64, {"operator-key-1": pub_b64}


@pytest.mark.skipif(
    not (SENTINELAGENT_PYTHON.is_file() and SENTINELAGENT_SCRIPT.is_file()),
    reason="Sibling sentinelagent runtime environment not present",
)
def test_task1_five_affected_operations_over_live_sentinelagent_http(tmp_path: Path) -> None:
    """Verify knowledge_import_file, voice_transcribe, move_path, copy_path, email_download_attachment live."""
    priv_b64, pub_keys = _fresh_keys()
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel-state", port, pub_keys)
    try:
        ws = (tmp_path / "workspaces").resolve()
        ws.mkdir()
        # Seed files inside authorized workspace
        (ws / "notes.md").write_text("# Notes\nCanonical digest consistency works.", encoding="utf-8")
        (ws / "orig.txt").write_text("hello p0", encoding="utf-8")
        wav_file = ws / "clip.wav"
        with wave.open(str(wav_file), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(8000)
            wf.writeframes(b"\x00\x00" * 1600)

        settings = Settings(
            base_dir=tmp_path,
            db_path=tmp_path / "p0_task1.db",
            secrets_vault_path=tmp_path / "vault.json",
            allowed_workspaces=(ws,),
            operator_token="p0-op-tok-1234",
            operator_token_ephemeral=False,
            operator_private_key_b64=priv_b64,
            security_mode="http",
            sentinel_base_url=base_url,
            sentinel_api_token=READER_TOK,
            sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
            model_provider="mock",
            voice_provider="fallback",
        )
        centre = PersonalAICommandCentre(settings)
        client = TestClient(create_app(centre))
        headers = {"Authorization": f"Bearer {settings.operator_token}"}

        # 1. knowledge_import_file
        kb_plan = ExecutionPlan(
            plan_id="plan-kb-file",
            command_text="Import notes.md",
            intent_summary="Import notes file",
            selected_agent_id="knowledge-agent",
            steps=[
                PlannedStep(
                    step_id="s-kb",
                    step_index=0,
                    title="Import workspace markdown file",
                    agent_id="knowledge-agent",
                    tool_name="knowledge_import_file",
                    operation="import",
                    target_resource="notes.md",
                    arguments={"path": "notes.md", "collection": "p0"},
                )
            ],
        )
        t_kb = centre.task_manager.create_task(command_text="Import notes.md", plan=kb_plan)
        r_kb = centre.orchestrator.run_task(t_kb.id, execute=True)
        assert r_kb.status == TaskStatus.COMPLETED, r_kb.error_message
        assert centre.knowledge_store.search("Canonical digest")

        # 2. voice_transcribe with audio_path
        vc_plan = ExecutionPlan(
            plan_id="plan-vc-wav",
            command_text="Transcribe clip.wav",
            intent_summary="Transcribe audio file",
            selected_agent_id="voice-agent",
            steps=[
                PlannedStep(
                    step_id="s-vc",
                    step_index=0,
                    title="Transcribe workspace WAV",
                    agent_id="voice-agent",
                    tool_name="voice_transcribe",
                    operation="stt",
                    target_resource="clip.wav",
                    arguments={"audio_path": "clip.wav", "transcript_text": "Open notes"},
                )
            ],
        )
        t_vc = centre.task_manager.create_task(command_text="Transcribe clip.wav", plan=vc_plan)
        r_vc = centre.orchestrator.run_task(t_vc.id, execute=True)
        assert r_vc.status == TaskStatus.COMPLETED, r_vc.error_message
        assert r_vc.steps[0].output["duration_sec"] == 0.2

        # 3. copy_path (source_path + dest_path)
        cp_plan = ExecutionPlan(
            plan_id="plan-cp",
            command_text="Copy orig.txt",
            intent_summary="Copy file",
            selected_agent_id="computer-agent",
            steps=[
                PlannedStep(
                    step_id="s-cp",
                    step_index=0,
                    title="Copy file in workspace",
                    agent_id="computer-agent",
                    tool_name="copy_path",
                    operation="copy",
                    target_resource="copies/copied.txt",
                    arguments={"source_path": "orig.txt", "dest_path": "copies/copied.txt"},
                )
            ],
        )
        t_cp = centre.task_manager.create_task(command_text="Copy orig.txt", plan=cp_plan)
        r_cp = centre.orchestrator.run_task(t_cp.id, execute=True)
        assert r_cp.status == TaskStatus.COMPLETED, r_cp.error_message
        assert (ws / "copies" / "copied.txt").read_text(encoding="utf-8") == "hello p0"

        # 4. move_path (approval-gated, source_path + dest_path)
        mv_plan = ExecutionPlan(
            plan_id="plan-mv",
            command_text="Move copied.txt",
            intent_summary="Move file",
            selected_agent_id="computer-agent",
            steps=[
                PlannedStep(
                    step_id="s-mv",
                    step_index=0,
                    title="Move file in workspace",
                    agent_id="computer-agent",
                    tool_name="move_path",
                    operation="move",
                    target_resource="moved/moved.txt",
                    arguments={"source_path": "copies/copied.txt", "dest_path": "moved/moved.txt"},
                    requires_approval=True,
                )
            ],
        )
        t_mv = centre.task_manager.create_task(command_text="Move copied.txt", plan=mv_plan)
        p_mv = centre.orchestrator.run_task(t_mv.id, execute=True)
        assert p_mv.status == TaskStatus.AWAITING_APPROVAL
        dec_res = client.post(
            f"/api/approvals/{p_mv.approvals[0].id}/decide",
            headers=headers,
            json={"approve": True},
        )
        assert dec_res.status_code == 200
        assert dec_res.json()["task"]["status"] == TaskStatus.COMPLETED.value
        assert (ws / "moved" / "moved.txt").is_file()
        assert not (ws / "copies" / "copied.txt").exists()

        # 5. email_download_attachment (approval-gated, workspace + destination)
        em_plan = ExecutionPlan(
            plan_id="plan-att",
            command_text="Download email attachment",
            intent_summary="Save rubric attachment",
            selected_agent_id="email-agent",
            steps=[
                PlannedStep(
                    step_id="s-att",
                    step_index=0,
                    title="Download attachment rubric.txt",
                    agent_id="email-agent",
                    tool_name="email_download_attachment",
                    operation="attachment",
                    target_resource="downloads/rubric.txt",
                    arguments={
                        "message_id": "msg-demo-1",
                        "attachment_name": "rubric.txt",
                        "destination": "downloads/rubric.txt",
                    },
                    requires_approval=True,
                )
            ],
        )
        t_em = centre.task_manager.create_task(command_text="Download attachment", plan=em_plan)
        p_em = centre.orchestrator.run_task(t_em.id, execute=True)
        assert p_em.status == TaskStatus.AWAITING_APPROVAL
        dec_em = client.post(
            f"/api/approvals/{p_em.approvals[0].id}/decide",
            headers=headers,
            json={"approve": True},
        )
        assert dec_em.status_code == 200
        assert dec_em.json()["task"]["status"] == TaskStatus.COMPLETED.value
        assert (ws / "downloads" / "rubric.txt").is_file()

        centre.close()
    finally:
        _stop(proc)


@pytest.mark.skipif(
    not (SENTINELAGENT_PYTHON.is_file() and SENTINELAGENT_SCRIPT.is_file()),
    reason="Sibling sentinelagent runtime environment not present",
)
def test_task2_and_task3_full_http_boundary_ed25519_tamper_replay_revoke_audit(tmp_path: Path) -> None:
    """Test real HTTP boundary end-to-end: approval -> Ed25519 sign -> grant -> redeem once -> tampers/replay fail."""
    priv_b64, pub_keys = _fresh_keys()
    wrong_signer = OperatorApprovalSigner(Ed25519PrivateKey.generate(), key_id="operator-key-1")
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel-state", port, pub_keys, ttl=30.0)
    try:
        ws = (tmp_path / "workspaces").resolve()
        ws.mkdir()
        (ws / "src.txt").write_text("sensitive", encoding="utf-8")

        settings = Settings(
            base_dir=tmp_path,
            db_path=tmp_path / "p0_task2.db",
            secrets_vault_path=tmp_path / "vault.json",
            allowed_workspaces=(ws,),
            operator_token="p0-op-tok-5678",
            operator_token_ephemeral=False,
            operator_private_key_b64=priv_b64,
            security_mode="http",
            sentinel_base_url=base_url,
            sentinel_api_token=READER_TOK,
            sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
            model_provider="mock",
        )
        centre = PersonalAICommandCentre(settings)
        app = create_app(centre)
        client = TestClient(app)
        op_headers = {"Authorization": f"Bearer {settings.operator_token}"}

        # 1. Submit approval-gated folder creation -> AWAITING_APPROVAL
        cmd = client.post(
            "/api/commands",
            headers=op_headers,
            json={"command_text": "Create a folder named P0VerifiedDir", "execute": True},
        )
        assert cmd.status_code == 200
        task = cmd.json()["task"]
        apr_id = task["approvals"][0]["id"]
        trace_id = task["trace_id"]

        # 2. Operator approves -> Personal AI signs Ed25519 proof -> SentinelAgent issues grant -> redeemed once
        dec = client.post(
            f"/api/approvals/{apr_id}/decide",
            headers=op_headers,
            json={"approve": True},
        )
        assert dec.status_code == 200
        assert dec.json()["approval"]["status"] == ApprovalStatus.APPROVED.value
        assert dec.json()["approval"]["approval_proof"] is not None
        assert dec.json()["task"]["status"] == TaskStatus.COMPLETED.value
        assert (ws / "P0VerifiedDir").is_dir()

        # 3. Verify SentinelAgent audit trail retains matching trace_id & zero private key leakage
        with httpx.Client(trust_env=False, timeout=3.0) as hc:
            audit_res = hc.get(
                f"{base_url}/api/audit",
                headers={"Authorization": f"Bearer {READER_TOK}"},
            )
            assert audit_res.status_code == 200
            trail = [e for e in audit_res.json().get("audit_trail", []) if e.get("trace_id") == trace_id]
            assert any(e["event_type"] == "EXTERNAL_ACTION_AUTHORIZATION" and e["decision"] == "ALLOW" for e in trail)
            assert any(e["event_type"] == "EXTERNAL_GRANT_REDEMPTION" and e["decision"] == "ALLOW" for e in trail)
            assert priv_b64 not in json.dumps(trail)

        # 4. Direct HTTP security contract tests on SecurityClient (tampered args/dest/proof/replay/revoke)
        sec = centre.security_client
        args = {"path": "DirectCheckDir", "exist_ok": False}
        _, dig, ws_str, dst_str = resolve_step_paths_and_digest(
            tool_name="create_directory",
            operation="mkdir",
            target_resource="DirectCheckDir",
            arguments=args,
            allowed_workspaces=(ws,),
        )
        assert ws_str and dst_str

        # Arbitrary non-empty approval_reference without proof is rejected
        forged_ref = sec.authorize_action(
            AuthorizeActionIntent(
                intent_id="i-forged-ref",
                task_id="t-x",
                trace_id="tr-x",
                runtime_id="runtime-computer-agent",
                executor_id="runtime-executor",
                tool_id="create_directory",
                operation="mkdir",
                workspace=ws_str,
                destination=dst_str,
                resource=dst_str,
                argument_digest=dig,
                nonce="n-forged-ref",
                approval_reference="fake-apr-123",
                approval_digest=dig,
            )
        )
        assert forged_ref.decision == ActionDecision.DENY

        # Wrong key proof is rejected
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc)
        bad_proof_dict = wrong_signer.sign_approval(
            approval_id="apr-wrong",
            task_id="t-x",
            step_id="s-x",
            trace_id="tr-x",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=dig,
            workspace=ws_str,
            destination=dst_str,
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=10)).isoformat(),
        )
        from personal_ai.schemas.security import OperatorApprovalProof
        wrong_key_resp = sec.authorize_action(
            AuthorizeActionIntent(
                intent_id="i-wrong-key",
                task_id="t-x",
                trace_id="tr-x",
                runtime_id="runtime-computer-agent",
                executor_id="runtime-executor",
                tool_id="create_directory",
                operation="mkdir",
                workspace=ws_str,
                destination=dst_str,
                resource=dst_str,
                argument_digest=dig,
                nonce="n-wrong-key",
                approval_reference="apr-wrong",
                approval_digest=dig,
                approval_proof=OperatorApprovalProof.model_validate(bad_proof_dict),
            )
        )
        assert wrong_key_resp.decision == ActionDecision.DENY

        # Valid signed proof issues grant; altered destination fails redemption; valid redemption succeeds ONCE
        good_proof = centre.operator_signer.sign_approval(
            approval_id="apr-http-ok",
            task_id="t-x",
            step_id="s-x",
            trace_id="tr-x",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=dig,
            workspace=ws_str,
            destination=dst_str,
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=10)).isoformat(),
        )
        ok_intent = AuthorizeActionIntent(
            intent_id="i-http-ok",
            task_id="t-x",
            trace_id="tr-x",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            workspace=ws_str,
            destination=dst_str,
            resource=dst_str,
            argument_digest=dig,
            nonce="n-http-ok",
            approval_reference="apr-http-ok",
            approval_digest=dig,
            approval_proof=OperatorApprovalProof.model_validate(good_proof),
        )
        ok_resp = sec.authorize_action(ok_intent)
        assert ok_resp.decision == ActionDecision.ALLOW and ok_resp.grant is not None

        # Replay of apr-http-ok rejected over HTTP
        rep_resp = sec.authorize_action(
            ok_intent.model_copy(update={"intent_id": "i-http-replay", "nonce": "n-http-rep"})
        )
        assert rep_resp.decision == ActionDecision.DENY
        assert rep_resp.reason == "operator_approval_replayed"

        # Altered arguments fail redemption
        bad_args_red = sec.redeem_grant(
            GrantRedeemRequest(
                grant_id=ok_resp.grant.grant_id,
                executor_id="runtime-executor",
                runtime_id="runtime-computer-agent",
                tool_id="create_directory",
                operation="mkdir",
                workspace=ws_str,
                destination=dst_str,
                trace_id="tr-x",
                actual_argument_digest=compute_canonical_digest({"tampered": True}),
            )
        )
        assert bad_args_red.redeemed is False

        # Altered destination fails redemption
        bad_dst_red = sec.redeem_grant(
            GrantRedeemRequest(
                grant_id=ok_resp.grant.grant_id,
                executor_id="runtime-executor",
                runtime_id="runtime-computer-agent",
                tool_id="create_directory",
                operation="mkdir",
                workspace=ws_str,
                destination=str(ws / "OtherDir"),
                trace_id="tr-x",
                actual_argument_digest=dig,
            )
        )
        assert bad_dst_red.redeemed is False

        # Genuine redemption succeeds once; second fails
        g_req = GrantRedeemRequest(
            grant_id=ok_resp.grant.grant_id,
            executor_id="runtime-executor",
            runtime_id="runtime-computer-agent",
            tool_id="create_directory",
            operation="mkdir",
            workspace=ws_str,
            destination=dst_str,
            trace_id="tr-x",
            actual_argument_digest=dig,
        )
        assert sec.redeem_grant(g_req).redeemed is True
        second = sec.redeem_grant(g_req)
        assert second.redeemed is False
        assert second.reason == "grant_already_redeemed"

        # Revocation via admin endpoint fails subsequent redemption
        good_proof_2 = centre.operator_signer.sign_approval(
            approval_id="apr-http-rev",
            task_id="t-rev",
            step_id="s-rev",
            trace_id="tr-rev",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=dig,
            workspace=ws_str,
            destination=dst_str,
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=10)).isoformat(),
        )
        rev_auth = sec.authorize_action(
            AuthorizeActionIntent(
                intent_id="i-http-rev",
                task_id="t-rev",
                trace_id="tr-rev",
                runtime_id="runtime-computer-agent",
                executor_id="runtime-executor",
                tool_id="create_directory",
                operation="mkdir",
                workspace=ws_str,
                destination=dst_str,
                resource=dst_str,
                argument_digest=dig,
                nonce="n-http-rev",
                approval_reference="apr-http-rev",
                approval_digest=dig,
                approval_proof=OperatorApprovalProof.model_validate(good_proof_2),
            )
        )
        assert rev_auth.grant is not None
        with httpx.Client(trust_env=False, timeout=2.0) as hc:
            r_rev = hc.post(
                f"{base_url}/api/admin/revoke-grant",
                headers={"Authorization": f"Bearer {ADMIN_TOK}"},
                json={"grant_id": rev_auth.grant.grant_id, "reason": "p0_test_revoke"},
            )
            assert r_rev.status_code == 200 and r_rev.json()["revoked"] is True
        rev_red = sec.redeem_grant(
            GrantRedeemRequest(
                grant_id=rev_auth.grant.grant_id,
                executor_id="runtime-executor",
                runtime_id="runtime-computer-agent",
                tool_id="create_directory",
                operation="mkdir",
                workspace=ws_str,
                destination=dst_str,
                trace_id="tr-rev",
                actual_argument_digest=dig,
            )
        )
        assert rev_red.redeemed is False
        assert rev_red.reason == "grant_revoked"

        # Stop SentinelAgent -> fail closed
        _stop(proc)
        with pytest.raises(SecurityServiceUnavailableError):
            sec.health()
        outage_task = centre.submit_command("Create folder named OutageDir", execute=True)
        assert outage_task.status == TaskStatus.FAILED
        assert not (ws / "OutageDir").exists()
        centre.close()
    finally:
        _stop(proc)

"""Phase 6 comprehensive end-to-end acceptance tests across security, agents, DB, and UI."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from tests.integration.test_phase4_dashboard import (
    ALL_RUNTIME_SECRETS,
    READER_TOK,
    _ephemeral_operator_keypair,
    _free_port,
    _spawn_sentinel,
    _stop_proc,
)

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.computer.executor import resolve_step_paths_and_digest
from personal_ai.integrations.messaging.providers import (
    MessagingTransientError,
    TelegramBotProvider,
)
from personal_ai.schemas.security import compute_caller_signature, utc_now_iso
from personal_ai.schemas.tasks import ExecutionPlan, PlannedStep, StepStatus, TaskStatus
from personal_ai.security.operator_signing import OperatorApprovalSigner


def _settings(tmp_path: Path, **extra) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    params = {
        "base_dir": tmp_path,
        "db_path": tmp_path / "phase6.db",
        "secrets_vault_path": tmp_path / "vault.json",
        "allowed_workspaces": (ws,),
        "operator_token": "p6-op-token-123456",
        "operator_token_ephemeral": False,
        "session_secret": "p6-session-secret-123456",
        "security_mode": "mock",
        "model_provider": "mock",
        "background_workers_enabled": False,
    }
    params.update(extra)
    return Settings(**params)


def _signed_headers(
    *,
    method: str,
    path: str,
    body_bytes: bytes,
    caller_id: str,
    secret: str,
) -> dict[str, str]:
    ts = utc_now_iso()
    nonce = uuid4().hex
    sig = compute_caller_signature(
        method=method,
        path=path,
        caller_id=caller_id,
        timestamp=ts,
        nonce=nonce,
        body_bytes=body_bytes,
        secret=secret.encode("utf-8"),
    )
    return {
        "Authorization": f"Bearer {READER_TOK}",
        "Content-Type": "application/json",
        "X-Sentinel-Caller-Id": caller_id,
        "X-Sentinel-Caller-Timestamp": ts,
        "X-Sentinel-Caller-Nonce": nonce,
        "X-Sentinel-Caller-Signature": sig,
    }


def test_phase6_security_lifecycle_negative_matrix_against_live_sentinelagent(
    tmp_path: Path,
) -> None:
    """Exercise all Phase 6 security negative cases & invalid HTTP inputs against live SentinelAgent."""
    priv_b64, pub_keys = _ephemeral_operator_keypair()
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sa_p6", port, pub_keys)
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)

    signer = OperatorApprovalSigner(
        Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64)),
        key_id="operator-key-1",
    )
    untrusted_signer = OperatorApprovalSigner(
        Ed25519PrivateKey.generate(),
        key_id="untrusted-key-99",
    )

    _, arg_digest, ws_root, resolved_dest = resolve_step_paths_and_digest(
        tool_name="create_directory",
        operation="mkdir",
        target_resource=None,
        arguments={"path": "NegMatrixDemo"},
        allowed_workspaces=(ws,),
    )
    assert ws_root and resolved_dest

    auth_url = f"{base_url}/api/v1/security/authorize"
    caller_id = "runtime-computer-agent"
    caller_secret = ALL_RUNTIME_SECRETS[caller_id]
    client = httpx.Client(trust_env=False, timeout=5.0)

    def _send_authorize(payload: dict) -> httpx.Response:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        hdrs = _signed_headers(
            method="POST",
            path="/api/v1/security/authorize",
            body_bytes=raw,
            caller_id=caller_id,
            secret=caller_secret,
        )
        return client.post(auth_url, content=raw, headers=hdrs)

    def _base_payload(approval_id: str, proof: dict | None) -> dict:
        return {
            "contract_version": "1.0",
            "intent_id": f"intent-{uuid4().hex[:8]}",
            "task_id": "task-p6",
            "step_id": "step-p6",
            "trace_id": "trace-p6",
            "runtime_id": caller_id,
            "executor_id": "runtime-executor",
            "tool_id": "create_directory",
            "operation": "mkdir",
            "workspace": ws_root,
            "destination": resolved_dest,
            "argument_digest": arg_digest,
            "nonce": uuid4().hex,
            "approval_reference": approval_id,
            "approval_digest": arg_digest,
            "approval_proof": proof,
        }

    try:
        now = datetime.now(timezone.utc)
        valid_proof = signer.sign_approval(
            approval_id="app-valid-1",
            task_id="task-p6",
            step_id="step-p6",
            trace_id="trace-p6",
            runtime_id=caller_id,
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=arg_digest,
            workspace=ws_root,
            destination=resolved_dest,
            approved_by="operator",
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=5)).isoformat(),
        )

        # Negative 1: Wrong task_id / trace_id / runtime_id
        for field, bad_val, expected_reason in (
            ("task_id", "task-wrong", "operator_approval_task_mismatch"),
            ("trace_id", "trace-wrong", "operator_approval_trace_mismatch"),
        ):
            p = _base_payload("app-valid-1", valid_proof)
            p[field] = bad_val
            r = _send_authorize(p)
            assert r.status_code == 200 and r.json()["decision"] == "DENY"
            assert expected_reason in r.json()["reason"]

        wrong_rt_proof = signer.sign_approval(
            approval_id="app-rt-mismatch",
            task_id="task-p6",
            step_id="step-p6",
            trace_id="trace-p6",
            runtime_id="runtime-email-agent",
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=arg_digest,
            workspace=ws_root,
            destination=resolved_dest,
            approved_by="operator",
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=5)).isoformat(),
        )
        r_rt = _send_authorize(_base_payload("app-rt-mismatch", wrong_rt_proof))
        assert r_rt.status_code == 200 and r_rt.json()["decision"] == "DENY"
        assert "operator_approval_runtime_mismatch" in r_rt.json()["reason"]

        # Negative 2: Modified destination & modified argument_digest
        bad_dest_payload = _base_payload("app-valid-1", valid_proof)
        bad_dest_payload["destination"] = str(ws / "OtherDir")
        r_dest = _send_authorize(bad_dest_payload)
        assert r_dest.json()["decision"] == "DENY"
        assert "destination_mismatch" in r_dest.json()["reason"]

        bad_arg_payload = _base_payload("app-valid-1", valid_proof)
        bad_arg_payload["argument_digest"] = "f" * 64
        bad_arg_payload["approval_digest"] = "f" * 64
        r_arg = _send_authorize(bad_arg_payload)
        assert r_arg.json()["decision"] == "DENY"
        assert "argument_digest_mismatch" in r_arg.json()["reason"]

        # Negative 3: Invalid signature
        bad_sig = dict(valid_proof)
        bad_sig["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        r_sig = _send_authorize(_base_payload("app-valid-1", bad_sig))
        assert r_sig.json()["decision"] == "DENY"
        assert "invalid_signature" in r_sig.json()["reason"]

        # Negative 4: Untrusted key_id
        untrusted_proof = untrusted_signer.sign_approval(
            approval_id="app-untrusted",
            task_id="task-p6",
            step_id="step-p6",
            trace_id="trace-p6",
            runtime_id=caller_id,
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=arg_digest,
            workspace=ws_root,
            destination=resolved_dest,
            approved_by="operator",
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=5)).isoformat(),
        )
        r_untrusted = _send_authorize(_base_payload("app-untrusted", untrusted_proof))
        assert r_untrusted.json()["decision"] == "DENY"
        assert "untrusted_key" in r_untrusted.json()["reason"]

        # Negative 5: Expired approval
        exp_proof = signer.sign_approval(
            approval_id="app-expired",
            task_id="task-p6",
            step_id="step-p6",
            trace_id="trace-p6",
            runtime_id=caller_id,
            executor_id="runtime-executor",
            tool_id="create_directory",
            operation="mkdir",
            argument_digest=arg_digest,
            workspace=ws_root,
            destination=resolved_dest,
            approved_by="operator",
            issued_at=(now - timedelta(minutes=10)).isoformat(),
            expires_at=(now - timedelta(minutes=2)).isoformat(),
        )
        r_exp = _send_authorize(_base_payload("app-expired", exp_proof))
        assert r_exp.json()["decision"] == "DENY"
        assert "expired" in r_exp.json()["reason"]

        # Negative 6: Valid consume once, then replay denied
        r_ok = _send_authorize(_base_payload("app-valid-1", valid_proof))
        assert r_ok.status_code == 200 and r_ok.json()["decision"] == "ALLOW"
        r_replay = _send_authorize(_base_payload("app-valid-1", valid_proof))
        assert r_replay.json()["decision"] == "DENY"
        assert "replayed" in r_replay.json()["reason"]

        # Negative 7: Raw HTTP boundary checks (401 missing caller headers, 403 bad signature & nonce replay, 415, 400, 413)
        raw_ok = json.dumps(_base_payload("app-unused", valid_proof)).encode("utf-8")
        assert client.post(
            auth_url,
            content=raw_ok,
            headers={"Authorization": f"Bearer {READER_TOK}", "Content-Type": "application/json"},
        ).status_code == 401
        assert client.post(
            auth_url,
            content=b"not json",
            headers={"Authorization": f"Bearer {READER_TOK}", "Content-Type": "text/plain"},
        ).status_code == 415
        assert client.post(
            auth_url,
            content=b"{bad-json",
            headers={"Authorization": f"Bearer {READER_TOK}", "Content-Type": "application/json"},
        ).status_code == 400
        big_body = b"{" + b'"a":"' + (b"x" * 70_000) + b'"}'
        assert client.post(
            auth_url,
            content=big_body,
            headers={"Authorization": f"Bearer {READER_TOK}", "Content-Type": "application/json"},
        ).status_code == 413

        replayed_hdrs = _signed_headers(
            method="POST",
            path="/api/v1/security/authorize",
            body_bytes=raw_ok,
            caller_id=caller_id,
            secret=caller_secret,
        )
        # First call passes caller auth (then denied on replayed approval)
        assert client.post(auth_url, content=raw_ok, headers=replayed_hdrs).status_code == 200
        # Exact same HMAC nonce rejected with 403 caller replay error
        r_nonce_replay = client.post(auth_url, content=raw_ok, headers=replayed_hdrs)
        assert r_nonce_replay.status_code == 403
    finally:
        client.close()
        _stop_proc(proc)


def test_phase6_multi_agent_ordering_failure_propagation_and_partial_execution(
    tmp_path: Path,
) -> None:
    """Verify all 6 manifests, depends_on step order, shared trace_id, and PARTIAL vs FAILED states."""
    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    try:
        manifests = centre.agent_registry.list_all()
        ids = {m.logical_id for m in manifests}
        assert ids == {
            "computer-agent",
            "email-agent",
            "messaging-agent",
            "daily-agent",
            "knowledge-agent",
            "voice-agent",
        }
        assert all(m.implemented and m.status.value == "active" for m in manifests)

        plan = ExecutionPlan(
            plan_id="plan-p6-partial",
            command_text="Write report then read missing file then create daily reminder",
            intent_summary="Test step ordering and partial failure propagation",
            selected_agent_id="computer-agent",
            steps=[
                PlannedStep(
                    step_id="step-write",
                    step_index=0,
                    title="Write workspace file",
                    agent_id="computer-agent",
                    tool_name="write_file",
                    operation="write",
                    target_resource="p6_note.txt",
                    arguments={"path": "p6_note.txt", "content": "Verified Step 1"},
                ),
                PlannedStep(
                    step_id="step-missing-read",
                    step_index=1,
                    title="Read missing file intentionally",
                    agent_id="computer-agent",
                    tool_name="read_file",
                    operation="read",
                    target_resource="does_not_exist.txt",
                    arguments={"path": "does_not_exist.txt"},
                    depends_on=["step-write"],
                ),
                PlannedStep(
                    step_id="step-daily-never",
                    step_index=2,
                    title="Daily task halted after step 2 failure",
                    agent_id="daily-agent",
                    tool_name="daily_create_task",
                    operation="write",
                    arguments={"title": "Should not run after failure"},
                    depends_on=["step-missing-read"],
                ),
            ],
        )
        task = centre.task_manager.create_task(command_text=plan.command_text, plan=plan)
        result = centre.orchestrator.run_task(task.id, execute=True)
        assert result.status == TaskStatus.PARTIAL
        assert result.steps[0].status == StepStatus.COMPLETED
        assert result.steps[1].status == StepStatus.FAILED
        assert result.steps[2].status == StepStatus.PLANNED
        assert len(centre.daily_store.list_tasks()) == 0

        audits = centre.audit.list_events(task_id=task.id)
        assert all(e.trace_id == task.trace_id for e in audits)
    finally:
        centre.close()


def test_phase6_interrupted_receipt_recovery_dpapi_fk_sync_and_audit_prune(
    tmp_path: Path,
) -> None:
    """Verify foreign keys, synchronous=FULL, Windows DPAPI, receipt replay recovery, and audit retention."""
    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    try:
        # 1. SQLite foreign keys & synchronous=FULL
        assert centre.store.connection.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert centre.store.connection.execute("PRAGMA synchronous;").fetchone()[0] == 2
        with pytest.raises(sqlite3.IntegrityError):
            with centre.store.lock, centre.store.connection:
                centre.store.connection.execute(
                    """
                    INSERT INTO task_steps (
                        id, task_id, step_index, title, tool_name, arguments_json, status, updated_at
                    ) VALUES ('s-orphan', 'nonexistent-task', 0, 'Orphan', 'read_file', '{}', 'planned', '2026-01-01')
                    """
                )

        # 2. Real Windows DPAPI test on Windows hosts
        if os.name == "nt":
            centre.secret_store.set_secret("dpapi:test", {"token": "win-dpapi-secret"})
            raw_vault = json.loads(settings.resolved_vault_path().read_text(encoding="utf-8"))
            assert raw_vault["dpapi:test"].startswith("dpapi:")
            assert centre.secret_store.get_secret("dpapi:test") == {"token": "win-dpapi-secret"}

        # 3. Interrupted execution receipt recovery (step 0 has succeeded receipt while still marked PLANNED)
        ws = settings.resolved_workspaces()[0]
        plan = ExecutionPlan(
            plan_id="plan-p6-receipt",
            command_text="Recover step 0 from receipt and execute step 1",
            intent_summary="Receipt recovery",
            selected_agent_id="computer-agent",
            steps=[
                PlannedStep(
                    step_id="s-rec-0",
                    step_index=0,
                    title="Already executed externally",
                    agent_id="computer-agent",
                    tool_name="create_directory",
                    operation="mkdir",
                    arguments={"path": "RecoveredAfterCrash"},
                    requires_approval=True,
                ),
                PlannedStep(
                    step_id="s-rec-1",
                    step_index=1,
                    title="Execute second non-approval step",
                    agent_id="daily-agent",
                    tool_name="daily_create_task",
                    operation="write",
                    arguments={"title": "Post-recovery task"},
                ),
            ],
        )
        task = centre.task_manager.create_task(command_text=plan.command_text, plan=plan)
        (ws / "RecoveredAfterCrash").mkdir()
        _, dig0, _, _ = resolve_step_paths_and_digest(
            tool_name="create_directory",
            operation="mkdir",
            target_resource=None,
            arguments={"path": "RecoveredAfterCrash"},
            allowed_workspaces=(ws,),
        )
        centre.store.save_receipt(
            idempotency_key=f"{task.id}:s-rec-0:{dig0}",
            task_id=task.id,
            step_id="s-rec-0",
            tool_name="create_directory",
            canonical_digest=dig0,
            grant_id="grant-prior",
            status="succeeded",
            receipt={"recovered": True},
        )
        resumed = centre.resume_task(task.id)
        assert resumed.status == TaskStatus.COMPLETED
        assert resumed.steps[0].verification == {"idempotent_replay": True}
        assert len(centre.daily_store.list_tasks()) == 1

        # 4. Audit stats & safe bounded retention pruning
        old_ts = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        with centre.store.lock, centre.store.connection:
            for i in range(5):
                centre.store.connection.execute(
                    """
                    INSERT INTO audit_events (id, timestamp, trace_id, task_id, actor_id, event_type, decision, details_json)
                    VALUES (?, ?, 'trace-old', NULL, 'test', 'OLD_EVENT', 'INFO', '{}')
                    """,
                    (f"evt-old-{i}", old_ts),
                )
        before_stats = centre.store.audit_stats()
        assert before_stats["count"] >= 5
        prune_res = centre.store.prune_audit_events(keep_days=90, keep_latest=3)
        assert prune_res["deleted"] >= 2
        assert centre.store.audit_stats()["count"] >= 3
    finally:
        centre.close()


def test_phase6_telegram_ambiguous_timeout_and_unfinished_endpoints(tmp_path: Path) -> None:
    """Verify ambiguous Telegram network timeouts are flagged honestly and 404/stub endpoints are explicit."""
    settings = _settings(
        tmp_path,
        messaging_provider="telegram",
        telegram_bot_token="123456:AAFakeTelegramPhase6SecretToken",
    )
    centre = PersonalAICommandCentre(settings)

    def timeout_transport(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Timed out waiting after server may have processed request")

    tg = TelegramBotProvider(
        settings,
        centre.store,
        transport=httpx.MockTransport(timeout_transport),
    )
    try:
        with pytest.raises(MessagingTransientError):
            tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key="ik-ambig-1")
        # Local DB has zero confirmed outbound 'sent' message after socket timeout (protocol ambiguity documented)
        outbound = [m for m in tg.read_messages("tg-chat-101") if m.get("direction") == "outbound"]
        assert outbound == []

        app = create_app(centre)
        client = TestClient(app)
        headers = {"Authorization": f"Bearer {settings.operator_token}"}
        # Unfinished OAuth callback endpoint does not exist (returns 404)
        cb_res = client.get("/api/email/oauth/callback?code=abc&state=xyz", headers=headers)
        assert cb_res.status_code == 404
    finally:
        tg.close()
        centre.close()


def test_phase6_dashboard_js_render_exercise_without_console_errors(tmp_path: Path) -> None:
    """Execute key inline dashboard JS rendering functions under Node VM to catch runtime JS errors."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js not available for JS execution verification")

    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    headers = {"Authorization": f"Bearer {settings.operator_token}"}
    try:
        app = create_app(centre)
        client = TestClient(app)
        html = client.get("/").text
        state = client.get("/api/state", headers=headers).json()
        script_match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
        assert script_match is not None
        js_code = script_match.group(1)

        # Strip auto-boot refreshState() DOM call? No, define safe stub DOM before eval in Node vm!
        harness = tmp_path / "ui_harness.mjs"
        harness.write_text(
            f"""
import vm from 'node:vm';
const elements = new Map();
function makeEl(id) {{
  if (!elements.has(id)) {{
    elements.set(id, {{
      id, value: '', textContent: '', innerHTML: '', className: '', disabled: false,
      style: {{}}, dataset: {{}},
      classList: {{ add(){{}}, remove(){{}} }},
    }});
  }}
  return elements.get(id);
}}
const context = {{
  console,
  JSON,
  Date,
  Math,
  Set,
  Map,
  Array,
  Object,
  String,
  Number,
  Boolean,
  encodeURIComponent,
  setTimeout: () => 0,
  clearTimeout: () => {{}},
  setInterval: () => 0,
  fetch: async () => ({{ ok: true, status: 200, json: async () => ({json.dumps(state)}) }}),
  localStorage: {{ _d: {{}}, getItem(k){{ return this._d[k] || null; }}, setItem(k,v){{ this._d[k]=String(v); }} }},
  sessionStorage: {{ _d: {{}}, getItem(k){{ return this._d[k] || null; }}, setItem(k,v){{ this._d[k]=String(v); }}, removeItem(k){{ delete this._d[k]; }} }},
  window: {{ addEventListener(){{}} }},
  document: {{
    getElementById(id) {{ return makeEl(id); }},
    querySelectorAll() {{ return []; }},
  }},
}};
vm.createContext(context);
vm.runInContext({json.dumps(js_code)}, context);
context.latestState = {json.dumps(state)};
context.loadedAuditEvents = {json.dumps(state.get("audit_events", []))};
makeEl('tokenInput').value = 'p6-op-token-123456';
context.unlockToken();
await context.refreshState();
context.applyAuditFilter();
context.clearDraftEditor();
if (!elements.get('agentsBox').innerHTML.includes('computer-agent')) {{
  throw new Error('agentsBox failed to render computer-agent');
}}
if (!elements.get('healthBox').innerHTML.includes('SentinelAgent')) {{
  throw new Error('healthBox failed to render SentinelAgent');
}}
if (!elements.get('workerHealthBox').innerHTML.includes('Worker')) {{
  throw new Error('workerHealthBox failed to render worker');
}}
console.log('UI_HARNESS_OK');
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [node_bin, str(harness)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"JS runtime error: {proc.stderr}"
        assert "UI_HARNESS_OK" in proc.stdout
    finally:
        centre.close()

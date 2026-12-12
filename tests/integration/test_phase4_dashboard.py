"""Phase 4 dashboard, API integration, draft sending, scheduling, and health tests."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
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
from personal_ai.integrations.email.providers import GmailOAuthProvider
from personal_ai.integrations.messaging.providers import TelegramBotProvider
from personal_ai.schemas.tasks import ApprovalStatus, TaskStatus

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / (
    "Scripts/python.exe" if os.name == "nt" else "bin/python"
)
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

ALL_RUNTIME_SECRETS = {
    "runtime-command-centre": "p4-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "p4-ca-secret-0123456789abcdef",
    "runtime-email-agent": "p4-em-secret-0123456789abcdef",
    "runtime-messaging-agent": "p4-ms-secret-0123456789abcdef",
    "runtime-daily-agent": "p4-da-secret-0123456789abcdef",
    "runtime-knowledge-agent": "p4-kb-secret-0123456789abcdef",
    "runtime-voice-agent": "p4-vc-secret-0123456789abcdef",
    "runtime-executor": "p4-ex-secret-0123456789abcdef",
}
READER_TOK = "p4-live-reader-token"
ADMIN_TOK = "p4-live-admin-token"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ephemeral_operator_keypair() -> tuple[str, dict[str, str]]:
    priv = Ed25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    return priv_b64, {"operator-key-1": pub_b64}


def _spawn_sentinel(state_dir: Path, port: int, pub_keys: dict[str, str]):
    env = os.environ.copy()
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["SENTINEL_API_TOKEN"] = READER_TOK
    env["SENTINEL_ADMIN_TOKEN"] = ADMIN_TOK
    env["SENTINEL_REQUIRE_AUTH"] = "true"
    env["SENTINEL_RUNTIME_SECRETS_JSON"] = json.dumps(ALL_RUNTIME_SECRETS)
    env["SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"] = json.dumps(pub_keys)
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
    deadline = time.time() + 12.0
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"SentinelAgent exited early ({proc.returncode}): {out}")
        try:
            r = httpx.get(
                f"{base_url}/api/v1/security/capabilities",
                headers={"Authorization": f"Bearer {READER_TOK}"},
                timeout=0.5,
            )
            if r.status_code == 200 and r.json().get("supports_signed_operator_approvals"):
                return proc, base_url
        except Exception:
            time.sleep(0.15)
    proc.terminate()
    raise RuntimeError("SentinelAgent did not become healthy in time")


def _stop_proc(proc) -> None:
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def _settings(tmp_path: Path, **extra) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    params = {
        "base_dir": tmp_path,
        "db_path": tmp_path / "phase4.db",
        "secrets_vault_path": tmp_path / "vault.json",
        "allowed_workspaces": (ws,),
        "operator_token": "p4-op-token-123456",
        "operator_token_ephemeral": False,
        "session_secret": "p4-session-secret-123456",
        "security_mode": "mock",
        "model_provider": "mock",
        "background_workers_enabled": False,
    }
    params.update(extra)
    return Settings(**params)


def test_dashboard_html_served_with_phase4_controls_and_valid_js(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    try:
        app = create_app(centre)
        client = TestClient(app)
        res = client.get("/")
        assert res.status_code == 200
        assert "text/html" in res.headers.get("content-type", "")
        assert res.headers.get("cache-control") == "no-store"
        assert "default-src 'self'" in res.headers.get("content-security-policy", "")

        html = res.text
        required_tokens = [
            "connStatusBadge",
            "loadingIndicator",
            "statusBanner",
            "errorBanner",
            "workerHealthBox",
            "cmdResultBox",
            "inspectTrace",
            "approvalsBox",
            "approvalHistoryBox",
            "decideApproval",
            "draftEditBanner",
            "draftCc",
            "draftAttachments",
            "clearDraftEditor",
            "openDraftForEdit",
            "saveDraft",
            "requestSelectedDraftSend",
            "sendSelectedDraftBtn",
            "schedConvId",
            "schedFor",
            "schedTz",
            "schedText",
            "createScheduledMessage",
            "scheduledMsgsBox",
            "cancelScheduledMessage",
            "agentsBox",
            "toggleAgent",
            "securitySummaryBox",
            "auditDecisionFilter",
            "auditBox",
        ]
        for token in required_tokens:
            assert token in html, f"Missing expected Phase 4 UI control/handler: {token}"

        script_match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
        assert script_match is not None
        js_code = script_match.group(1)

        node_bin = shutil.which("node")
        if node_bin:
            js_file = tmp_path / "dashboard_check.js"
            js_file.write_text(js_code, encoding="utf-8")
            proc = subprocess.run(
                [node_bin, "--check", str(js_file)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc.returncode == 0, f"Inline dashboard JS syntax error: {proc.stderr}"
    finally:
        centre.close()


def test_dashboard_api_flows_draft_edit_selected_send_schedule_cancel_and_agents(tmp_path: Path) -> None:
    if not SENTINELAGENT_PYTHON.exists():
        pytest.skip("SentinelAgent venv not available")

    port = _free_port()
    priv_b64, pub_keys = _ephemeral_operator_keypair()
    proc, base_url = _spawn_sentinel(tmp_path / "sa_state", port, pub_keys)

    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    (ws / "attach.txt").write_text("Phase 4 verified attachment", encoding="utf-8")

    gmail_state: dict[str, object] = {"send_calls": 0, "sent_raw": "", "drafts": {}}
    tg_state = {"send_calls": 0}

    def _raw_to_draft_msg(draft_id: str, raw_b64: str) -> dict[str, object]:
        mime_bytes = base64.urlsafe_b64decode(raw_b64 + "===")
        parsed = message_from_bytes(mime_bytes)
        headers_list = [
            {"name": "To", "value": str(parsed.get("To") or "")},
            {"name": "Subject", "value": str(parsed.get("Subject") or "")},
        ]
        if parsed.get("Cc"):
            headers_list.append({"name": "Cc", "value": str(parsed.get("Cc"))})
        return {
            "id": draft_id,
            "raw": raw_b64,
            "message": {
                "id": f"msg-{draft_id}",
                "threadId": "thr-1",
                "payload": {"headers": headers_list},
            },
        }

    def gmail_handler(request: httpx.Request) -> httpx.Response:
        drafts = gmail_state["drafts"]  # type: ignore[assignment]
        if request.url.path.endswith("/messages") and request.method == "GET":
            return httpx.Response(
                200,
                json={"messages": [{"id": "inbox-1", "threadId": "thr-1"}]},
            )
        if "/messages/inbox-1" in request.url.path and request.method == "GET":
            body_b64 = base64.urlsafe_b64encode(b"Hello from Alice").decode("ascii").rstrip("=")
            return httpx.Response(
                200,
                json={
                    "id": "inbox-1",
                    "threadId": "thr-1",
                    "snippet": "Hello from Alice",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "alice@example.com"},
                            {"name": "To", "value": "me@example.com"},
                            {"name": "Subject", "value": "Quarterly Check-in"},
                        ],
                        "body": {"data": body_b64},
                    },
                },
            )
        if request.url.path.endswith("/drafts") and request.method == "GET":
            return httpx.Response(200, json={"drafts": list(drafts.values())})
        if request.url.path.endswith("/drafts") and request.method == "POST":
            payload = json.loads(request.content.decode("utf-8"))
            did = f"gd-{len(drafts) + 1}"
            item = _raw_to_draft_msg(did, payload["message"]["raw"])
            drafts[did] = item
            return httpx.Response(200, json=item)
        if "/drafts/" in request.url.path and request.method == "GET":
            did = request.url.path.rsplit("/", 1)[-1]
            if did in drafts:
                return httpx.Response(200, json=drafts[did])
            return httpx.Response(404, json={"error": {"message": "Draft not found"}})
        if "/drafts/" in request.url.path and request.method == "PUT":
            did = request.url.path.rsplit("/", 1)[-1]
            if did not in drafts:
                return httpx.Response(404, json={"error": {"message": "Draft not found"}})
            payload = json.loads(request.content.decode("utf-8"))
            item = _raw_to_draft_msg(did, payload["message"]["raw"])
            drafts[did] = item
            return httpx.Response(200, json=item)
        if request.url.path.endswith("/drafts/send") and request.method == "POST":
            gmail_state["send_calls"] = int(gmail_state["send_calls"]) + 1
            payload = json.loads(request.content.decode("utf-8"))
            did = payload["id"]
            gmail_state["sent_raw"] = drafts[did]["raw"]
            return httpx.Response(200, json={"id": f"gm-sent-{gmail_state['send_calls']}", "threadId": "thr-1"})
        return httpx.Response(404)

    def tg_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/getUpdates"):
            return httpx.Response(200, json={"ok": True, "result": []})
        if request.url.path.endswith("/sendMessage"):
            tg_state["send_calls"] += 1
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 900 + tg_state["send_calls"]}})
        return httpx.Response(404)

    settings = _settings(
        tmp_path,
        security_mode="http",
        sentinel_base_url=base_url,
        sentinel_api_token=READER_TOK,
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
        operator_key_id="operator-key-1",
        operator_private_key_b64=priv_b64,
        background_workers_enabled=True,
        worker_poll_interval_sec=0.5,
        email_provider="gmail",
        gmail_client_id="gmail-cid",
        gmail_client_secret="gmail-secret",
        messaging_provider="telegram",
        telegram_bot_token="123456:FakeBotTokenPhase4",
    )
    centre = PersonalAICommandCentre(
        settings,
        app_launcher_override=lambda app, args: {"launched": True, "app": app, "args": args},
    )
    gmail = GmailOAuthProvider(
        settings,
        centre.store,
        centre.secret_store,
        transport=httpx.MockTransport(gmail_handler),
        allowed_workspaces=(ws,),
    )
    tg = TelegramBotProvider(
        settings,
        centre.store,
        transport=httpx.MockTransport(tg_handler),
    )
    centre.secret_store.set_secret(
        "oauth:gmail:default",
        {"access_token": "live-gm-tok-p4", "refresh_token": "live-gm-ref-p4"},
    )
    centre.email_provider = gmail
    centre.messaging_provider = tg
    centre.agents["email-agent"].provider = gmail  # type: ignore[attr-defined]
    centre.agents["messaging-agent"].provider = tg  # type: ignore[attr-defined]

    headers = {"Authorization": f"Bearer {settings.operator_token}"}
    try:
        app = create_app(centre)
        with TestClient(app) as client:
            # 1. Auth required for protected dashboard endpoints
            assert client.get("/api/state").status_code == 401
            assert client.get("/api/workers/health").status_code == 401
            assert client.post("/api/email/drafts/missing/request-send", json={}).status_code == 401

            # 2. Worker health & initial /api/state
            w_res = client.get("/api/workers/health", headers=headers)
            assert w_res.status_code == 200
            assert w_res.json()["worker"]["status"] == "running"

            state0 = client.get("/api/state", headers=headers).json()
            assert state0["integrations"]["sentinelagent"]["health"]["healthy"] is True
            assert state0["integrations"]["scheduler_worker"]["status"] == "running"
            assert state0["email"]["error"] is None
            assert state0["email"]["drafts_error"] is None
            assert state0["messaging"]["error"] is None
            assert len(state0["email"]["messages"]) == 1
            for agent in state0["agents"]:
                assert agent["availability"] == "available"

            # 3. Create draft -> Edit draft -> Request gated send on selected draft
            c_res = client.post(
                "/api/email/drafts",
                headers=headers,
                json={
                    "to": ["alice@example.com"],
                    "cc": ["bob@example.com"],
                    "subject": "Initial Subject",
                    "body": "Initial body",
                    "attachments": [str(ws / "attach.txt")],
                },
            )
            assert c_res.status_code == 200
            draft_id = c_res.json()["draft"]["id"]

            u_res = client.put(
                f"/api/email/drafts/{draft_id}",
                headers=headers,
                json={
                    "to": ["alice@example.com"],
                    "cc": ["carol@example.com"],
                    "subject": "Updated Phase 4 Subject",
                    "body": "Updated verified draft body",
                    "attachments": [str(ws / "attach.txt")],
                },
            )
            assert u_res.status_code == 200
            assert u_res.json()["draft"]["subject"] == "Updated Phase 4 Subject"

            req_res = client.post(
                f"/api/email/drafts/{draft_id}/request-send",
                headers=headers,
                json={},
            )
            assert req_res.status_code == 200
            req_payload = req_res.json()
            task = req_payload["task"]
            approval = req_payload["approval"]
            assert task["status"] == TaskStatus.AWAITING_APPROVAL.value
            assert approval is not None
            assert approval["action_type"] == "send"
            assert task["steps"][0]["tool_name"] == "email_send"
            assert task["steps"][0]["arguments"]["draft_id"] == draft_id
            assert gmail_state["send_calls"] == 0

            # Approval visible in /api/state pending_approvals with expiry & target
            state1 = client.get("/api/state", headers=headers).json()
            matching_pending = [a for a in state1["pending_approvals"] if a["id"] == approval["id"]]
            assert len(matching_pending) == 1
            assert matching_pending[0]["destination"] == "alice@example.com"
            assert matching_pending[0]["expires_at"]

            # Approve via API -> executes exact edited draft via live SentinelAgent
            dec_res = client.post(
                f"/api/approvals/{approval['id']}/decide",
                headers=headers,
                json={"approve": True, "reason": "Dashboard approved"},
            )
            assert dec_res.status_code == 200
            dec_data = dec_res.json()
            assert dec_data["approval"]["status"] == ApprovalStatus.APPROVED.value
            assert dec_data["approval"]["approval_proof"]
            assert dec_data["approval"]["approval_proof"]["signature"]
            assert dec_data["task"]["status"] == TaskStatus.COMPLETED.value
            assert gmail_state["send_calls"] == 1

            raw_mime = base64.urlsafe_b64decode(str(gmail_state["sent_raw"]) + "===").decode("utf-8", errors="replace")
            assert "Updated Phase 4 Subject" in raw_mime
            assert "carol@example.com" in raw_mime
            assert "Updated verified draft body" in raw_mime

            # Draft is now marked sent and appears in recent_approvals
            state2 = client.get("/api/state", headers=headers).json()
            sent_drafts = [d for d in state2["email"]["drafts"] if d["id"] == draft_id]
            assert len(sent_drafts) == 1 and sent_drafts[0]["status"] == "sent"
            assert any(a["id"] == approval["id"] and a["status"] == "approved" for a in state2["recent_approvals"])

            # Re-sending an already-sent draft is rejected (400), unknown draft -> 404
            dup_res = client.post(f"/api/email/drafts/{draft_id}/request-send", headers=headers, json={})
            assert dup_res.status_code == 400
            assert client.post("/api/email/drafts/does-not-exist/request-send", headers=headers, json={}).status_code == 404

            # 4. Approval rejection flow updates recent_approvals and task failure
            rej_cmd = client.post(
                "/api/commands",
                headers=headers,
                json={"command_text": "Open Antigravity", "execute": True},
            ).json()["task"]
            rej_aid = rej_cmd["approvals"][0]["id"]
            rej_dec = client.post(
                f"/api/approvals/{rej_aid}/decide",
                headers=headers,
                json={"approve": False, "reason": "Operator rejected"},
            ).json()
            assert rej_dec["approval"]["status"] == ApprovalStatus.REJECTED.value
            assert rej_dec["task"]["status"] == TaskStatus.CANCELLED.value

            # 5. Scheduled message creation -> pending_approval -> cancellation (never sent)
            future_utc = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
            sched_res = client.post(
                "/api/messaging/scheduled",
                headers=headers,
                json={
                    "conversation_id": "tg-chat-555111",
                    "text": "Reminder before meeting",
                    "scheduled_for": future_utc,
                    "timezone": "UTC",
                },
            )
            assert sched_res.status_code == 200
            sched_data = sched_res.json()
            job_id = sched_data["job"]["id"]
            assert sched_data["job"]["status"] == "pending_approval"
            assert sched_data["approval"]["status"] == "pending"

            state3 = client.get("/api/state", headers=headers).json()
            assert any(m["id"] == job_id and m["status"] == "pending_approval" for m in state3["messaging"]["scheduled_messages"])

            cancel_res = client.post(f"/api/messaging/scheduled/{job_id}/cancel", headers=headers, json={})
            assert cancel_res.status_code == 200
            assert cancel_res.json()["job"]["status"] == "cancelled"
            assert tg_state["send_calls"] == 0

            # 6. Agent toggle syncs backend availability & blocks disabled execution
            tog_off = client.post("/api/agents/computer-agent/toggle", headers=headers, json={"enabled": False})
            assert tog_off.status_code == 200
            assert tog_off.json()["agent"]["status"] == "disabled"

            state4 = client.get("/api/state", headers=headers).json()
            ca_row = next(a for a in state4["agents"] if a["logical_id"] == "computer-agent")
            assert ca_row["availability"] == "disabled"

            disabled_cmd = client.post(
                "/api/commands",
                headers=headers,
                json={"command_text": "Open Antigravity", "execute": True},
            ).json()["task"]
            assert disabled_cmd["status"] == TaskStatus.FAILED.value
            assert "disabled" in (disabled_cmd.get("error_message") or "").lower()

            tog_on = client.post("/api/agents/computer-agent/toggle", headers=headers, json={"enabled": True})
            assert tog_on.status_code == 200
            assert tog_on.json()["agent"]["status"] == "active"

            state5 = client.get("/api/state", headers=headers).json()
            ca_row_on = next(a for a in state5["agents"] if a["logical_id"] == "computer-agent")
            assert ca_row_on["availability"] == "available"

            # 7. Audit events correlate via trace_id without leaking secrets
            audit_res = client.get(f"/api/audit?trace_id={task['trace_id']}", headers=headers)
            assert audit_res.status_code == 200
            assert audit_res.json()["count"] >= 2
            assert "live-gm-tok-p4" not in audit_res.text
            assert "FakeBotTokenPhase4" not in audit_res.text
    finally:
        gmail.close()
        tg.close()
        centre.close()
        _stop_proc(proc)


def test_dashboard_surfaces_connector_errors_unavailable_agents_and_sentinel_outage(tmp_path: Path) -> None:
    dead_port = _free_port()
    dead_url = f"http://127.0.0.1:{dead_port}"
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)

    def failing_gmail_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/drafts/existing-outage-draft") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "existing-outage-draft",
                    "message": {
                        "id": "msg-outage",
                        "payload": {
                            "headers": [
                                {"name": "To", "value": "recipient@example.com"},
                                {"name": "Subject", "value": "Outage Check"},
                            ]
                        },
                    },
                },
            )
        return httpx.Response(500, json={"error": {"message": "Upstream Gmail outage"}})

    settings = _settings(
        tmp_path,
        security_mode="http",
        sentinel_base_url=dead_url,
        sentinel_api_token="dead-tok",
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
        email_provider="gmail",
        gmail_client_id="gmail-cid",
        gmail_client_secret="gmail-secret",
        # Leave telegram_bot_token empty so messaging-agent is unauthenticated/unavailable
        messaging_provider="telegram",
        telegram_bot_token="",
    )
    centre = PersonalAICommandCentre(settings)
    gmail = GmailOAuthProvider(
        settings,
        centre.store,
        centre.secret_store,
        transport=httpx.MockTransport(failing_gmail_handler),
        allowed_workspaces=(ws,),
    )
    centre.secret_store.set_secret(
        "oauth:gmail:default",
        {"access_token": "err-gm-tok", "refresh_token": "err-gm-ref"},
    )
    centre.email_provider = gmail
    centre.agents["email-agent"].provider = gmail  # type: ignore[attr-defined]
    centre.agent_registry.set_enabled("knowledge-agent", False)

    headers = {"Authorization": f"Bearer {settings.operator_token}"}
    try:
        app = create_app(centre)
        client = TestClient(app)

        # Upstream Gmail 500 during draft creation surfaces as HTTP 503
        draft_res = client.post(
            "/api/email/drafts",
            headers=headers,
            json={
                "to": ["recipient@example.com"],
                "subject": "Outage Check",
                "body": "Must fail cleanly when Gmail upstream returns 500.",
            },
        )
        assert draft_res.status_code == 503

        state = client.get("/api/state", headers=headers).json()
        assert state["integrations"]["sentinelagent"]["health"]["healthy"] is False
        assert state["integrations"]["sentinelagent"]["health"].get("error")
        assert state["integrations"]["scheduler_worker"]["status"] == "stopped"
        assert state["email"]["error"] is not None
        assert "500" in state["email"]["error"] or "Gmail" in state["email"]["error"]
        assert state["email"]["drafts_error"] is not None

        agents_by_id = {a["logical_id"]: a for a in state["agents"]}
        assert agents_by_id["knowledge-agent"]["availability"] == "disabled"
        assert agents_by_id["messaging-agent"]["availability"] in {"unavailable", "unhealthy"}
        assert agents_by_id["computer-agent"]["availability"] == "unhealthy"
        assert "SentinelAgent" in (agents_by_id["computer-agent"].get("health_detail") or "")

        # Requesting draft send during SentinelAgent outage fails closed without creating an unauthenticated bypass
        outage_send = client.post("/api/email/drafts/existing-outage-draft/request-send", headers=headers, json={})
        assert outage_send.status_code == 200
        assert outage_send.json()["task"]["status"] == TaskStatus.FAILED.value
    finally:
        gmail.close()
        centre.close()

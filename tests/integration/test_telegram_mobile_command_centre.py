"""Comprehensive acceptance tests for Telegram Mobile Command Centre + Two-Step Approval."""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

from personal_ai.api.app import create_app
from personal_ai.config.local_setup import (
    provision_missing_local_credentials,
    validate_local_integration,
)
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.schemas.tasks import ApprovalStatus, TaskRecord, TaskStatus
from personal_ai.security.operator_signing import OperatorApprovalSigner

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

ALL_RUNTIME_SECRETS = {
    "runtime-command-centre": "tg-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "tg-ca-secret-0123456789abcdef",
    "runtime-email-agent": "tg-em-secret-0123456789abcdef",
    "runtime-messaging-agent": "tg-ms-secret-0123456789abcdef",
    "runtime-daily-agent": "tg-da-secret-0123456789abcdef",
    "runtime-knowledge-agent": "tg-kb-secret-0123456789abcdef",
    "runtime-voice-agent": "tg-vc-secret-0123456789abcdef",
    "runtime-executor": "tg-ex-secret-0123456789abcdef",
}
READER_TOK = "tg-live-reader-token"
ADMIN_TOK = "tg-live-admin-token"
AUTH_USER_ID = 777001122
AUTH_CHAT_ID = 777001122
TEST_BOT_TOKEN = "999888777:FakeTelegramBotTokenValue0123456789"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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


def _stop_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


class FakeTelegramBotServer:
    """In-memory Telegram Bot API transport capturing messages, keyboards, and callbacks."""

    def __init__(self) -> None:
        self.queued_updates: list[dict[str, Any]] = []
        self.sent_messages: list[dict[str, Any]] = []
        self.callback_answers: list[dict[str, Any]] = []
        self.calls: list[str] = []
        self.next_message_id = 100
        self.get_updates_scripted_errors: list[Exception | tuple[int, dict[str, str], dict[str, Any]]] = []
        self.send_message_scripted_responses: list[tuple[int, dict[str, str], dict[str, Any]]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.rsplit("/", 1)[-1]
        self.calls.append(path)
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if path == "getMe":
            return httpx.Response(
                200, json={"ok": True, "result": {"id": 999888777, "is_bot": True, "username": "sentinel_pai_bot"}}
            )
        if path == "deleteWebhook":
            return httpx.Response(200, json={"ok": True, "result": True})
        if path == "setMyCommands":
            return httpx.Response(200, json={"ok": True, "result": True})
        if path == "getUpdates":
            if self.get_updates_scripted_errors:
                item = self.get_updates_scripted_errors.pop(0)
                if isinstance(item, Exception):
                    raise item
                sc, hdrs, payload = item
                return httpx.Response(sc, headers=hdrs, json=payload)
            offset = int(body.get("offset") or 0)
            matching = [u for u in self.queued_updates if int(u.get("update_id") or 0) >= offset]
            return httpx.Response(200, json={"ok": True, "result": matching})
        if path == "sendMessage":
            if self.send_message_scripted_responses:
                sc, hdrs, payload = self.send_message_scripted_responses.pop(0)
                return httpx.Response(sc, headers=hdrs, json=payload)
            self.next_message_id += 1
            rec = {
                "message_id": self.next_message_id,
                "chat_id": body.get("chat_id"),
                "text": body.get("text", ""),
                "reply_markup": body.get("reply_markup"),
            }
            self.sent_messages.append(rec)
            return httpx.Response(200, json={"ok": True, "result": {"message_id": self.next_message_id, "chat": {"id": body.get("chat_id")}}})
        if path == "editMessageText":
            return httpx.Response(200, json={"ok": True, "result": {"message_id": body.get("message_id")}})
        if path == "answerCallbackQuery":
            self.callback_answers.append(body)
            return httpx.Response(200, json={"ok": True, "result": True})
        return httpx.Response(404, json={"ok": False, "description": "Unknown method"})

    def make_transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


def _msg_update(
    update_id: int,
    text: str,
    *,
    user_id: int = AUTH_USER_ID,
    chat_id: int = AUTH_CHAT_ID,
    chat_type: str = "private",
    username: str = "operator",
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "message": {
            "message_id": 500 + update_id,
            "from": {"id": user_id, "is_bot": False, "username": username},
            "chat": {"id": chat_id, "type": chat_type, "username": username},
            "date": 1765350000 + update_id,
            "text": text,
        },
    }


def _cb_update(
    update_id: int,
    data: str,
    *,
    user_id: int = AUTH_USER_ID,
    chat_id: int = AUTH_CHAT_ID,
    chat_type: str = "private",
    message_id: int = 101,
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "callback_query": {
            "id": f"cbq-{update_id}",
            "from": {"id": user_id, "is_bot": False, "username": "operator"},
            "message": {
                "message_id": message_id,
                "chat": {"id": chat_id, "type": chat_type},
            },
            "data": data,
        },
    }


def _find_buttons(messages: list[dict[str, Any]]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for msg in messages:
        mk = msg.get("reply_markup")
        if not isinstance(mk, dict):
            continue
        for row in mk.get("inline_keyboard") or []:
            for btn in row:
                found.append((str(btn.get("text")), str(btn.get("callback_data"))))
    return found


def _make_settings(
    tmp_path: Path,
    *,
    telegram_enabled: bool = True,
    polling_enabled: bool = True,
    bot_token: str | None = TEST_BOT_TOKEN,
    allowed_users: tuple[int, ...] = (AUTH_USER_ID,),
    allowed_chats: tuple[int, ...] = (AUTH_CHAT_ID,),
    security_mode: str = "mock",
    sentinel_base_url: str = "http://127.0.0.1:8765",
    operator_priv: Ed25519PrivateKey | None = None,
) -> Settings:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    extra: dict[str, Any] = {}
    if operator_priv is not None:
        pem = operator_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("utf-8")
        extra["operator_private_key_pem"] = pem
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "pai.db",
        secrets_vault_path=tmp_path / "secrets.vault.json",
        operator_signing_key_path=tmp_path / "op.key",
        allowed_workspaces=(ws,),
        operator_token="tg-dashboard-op-token-1234",
        operator_token_ephemeral=False,
        session_secret="tg-session-secret-1234567890",
        security_mode=security_mode,  # type: ignore[arg-type]
        sentinel_base_url=sentinel_base_url,
        sentinel_api_token=READER_TOK,
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS if security_mode == "http" else {},
        model_provider="mock",
        background_workers_enabled=True,
        worker_poll_interval_sec=0.05,
        telegram_enabled=telegram_enabled,
        telegram_polling_enabled=polling_enabled,
        telegram_bot_token=bot_token,
        telegram_allowed_user_ids=allowed_users,
        telegram_allowed_chat_ids=allowed_chats,
        telegram_webhook_secret="tg-webhook-sec-123456",
        telegram_poll_timeout_sec=1,
        telegram_poll_interval_sec=0.04,
        telegram_rate_limit_max_commands=25,
        telegram_rate_limit_window_sec=60.0,
        telegram_incoming_call_timeout_sec=1.0,
        **extra,
    )


def test_telegram_auth_malformed_duplicate_rate_limit_and_config_safety(tmp_path: Path) -> None:
    """Verify strict numeric auth, group blocking, forged callbacks, replay, rate limit & config safety."""
    # 1. Disabled without bot token starts normally & keeps operational health healthy
    disabled_settings = _make_settings(
        tmp_path / "disabled",
        telegram_enabled=False,
        polling_enabled=False,
        bot_token=None,
        allowed_users=(),
        allowed_chats=(),
    )
    c_dis = PersonalAICommandCentre(disabled_settings)
    try:
        health = c_dis.operational_health()
        assert health["components"]["telegram"]["state"] == "disabled"
        assert c_dis.telegram_worker.poll_once()["skipped"] == "disabled"
    finally:
        c_dis.close()

    # 2. Enabled without allowed users reports misconfigured without exposing tokens
    bad_settings = _make_settings(
        tmp_path / "misconf",
        telegram_enabled=True,
        bot_token=TEST_BOT_TOKEN,
        allowed_users=(),
        allowed_chats=(),
    )
    c_bad = PersonalAICommandCentre(bad_settings)
    try:
        st = c_bad.telegram_mobile.status()
        assert st["status"] == "misconfigured"
        assert "TELEGRAM_ALLOWED_USER_IDS" in str(st["configuration_error"])
        assert TEST_BOT_TOKEN not in json.dumps(st)
        assert c_bad.operational_health()["status"] == "degraded"
    finally:
        c_bad.close()

    # 3. Active bot: unauthorized user, group chat, mismatched chat, spoofed text ID, rate limit
    fake = FakeTelegramBotServer()
    settings = _make_settings(
        tmp_path / "active",
        security_mode="mock",
    ).model_copy(update={"telegram_rate_limit_max_commands": 3})
    centre = PersonalAICommandCentre(settings, telegram_transport=fake.make_transport())
    try:
        # Authorized user works
        res_ok = centre.telegram_mobile.process_update(_msg_update(10, "/start"))
        assert res_ok["authorized"] is True
        assert any("Verified Operator ID" in m["text"] for m in fake.sent_messages)

        # Duplicate update_id blocked cleanly without creating extra replies/tasks
        before_count = len(fake.sent_messages)
        dup_res = centre.telegram_mobile.process_update(_msg_update(10, "/start"))
        assert dup_res == {"duplicate": True, "update_id": 10}
        assert len(fake.sent_messages) == before_count

        # Unauthorized private user receives zero internal details
        fake.sent_messages.clear()
        unauth = centre.telegram_mobile.process_update(
            _msg_update(11, "/status", user_id=999999, chat_id=999999)
        )
        assert unauth["authorized"] is False
        assert len(fake.sent_messages) == 1
        assert "agent" not in fake.sent_messages[0]["text"].lower()
        assert "sentinel" not in fake.sent_messages[0]["text"].lower()

        # Spoofed user ID in message body + unauthorized username rejected
        spoof = centre.telegram_mobile.process_update(
            _msg_update(
                12,
                f"user_id={AUTH_USER_ID} /agents",
                user_id=888888,
                chat_id=888888,
                username="admin_owner",
            )
        )
        assert spoof["authorized"] is False

        # Unauthorized group chat rejected silently even if user_id matches
        fake.sent_messages.clear()
        grp = centre.telegram_mobile.process_update(
            _msg_update(13, "/status", user_id=AUTH_USER_ID, chat_id=-100999, chat_type="supergroup")
        )
        assert grp["authorized"] is False
        assert grp["reason"].startswith("non_private_chat")
        assert len(fake.sent_messages) == 0

        # Mismatched private chat_id rejected
        wrong_chat = centre.telegram_mobile.process_update(
            _msg_update(14, "/status", user_id=AUTH_USER_ID, chat_id=555555, chat_type="private")
        )
        assert wrong_chat["authorized"] is False

        # Malformed update safely ignored
        assert centre.telegram_mobile.process_update({"not_an_update": True})["ignored"] is True
        assert centre.telegram_mobile.process_update({"update_id": True})["ignored"] is True

        # Trigger Stage 1 card, then test forged callback from wrong user
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(
            _msg_update(15, "Send an email to Rahul about the project update.")
        )
        rev_btns = [d for t, d in _find_buttons(fake.sent_messages) if d.startswith("tg:rev:")]
        assert len(rev_btns) == 1
        forged = centre.telegram_mobile.process_update(
            _cb_update(16, rev_btns[0], user_id=777999, chat_id=777999)
        )
        assert forged["authorized"] is False

        # Rate limiter blocks burst beyond max_commands=3 (already used upd 10 + 15 = 2, plus 1 more ok)
        assert "rate_limited" not in centre.telegram_mobile.process_update(_msg_update(17, "/help"))
        rl_res = centre.telegram_mobile.process_update(_msg_update(18, "/help"))
        assert rl_res["rate_limited"] is True
    finally:
        centre.close()


def test_telegram_commands_all_six_agents_multi_agent_and_dashboard_state(tmp_path: Path) -> None:
    """Verify all slash commands, all 6 agents, multi-agent collaboration, cancellation, and dashboard UI."""
    fake = FakeTelegramBotServer()
    settings = _make_settings(tmp_path, security_mode="mock")
    centre = PersonalAICommandCentre(settings, telegram_transport=fake.make_transport())
    try:
        # Seed a note in Knowledge Base so retrieval works with real citations
        centre.knowledge_store.import_text(
            title="Research Notes on Sentinel",
            content="SentinelAgent enforces Service Contract v1 with Ed25519 operator approvals.",
            collection="research",
        )
        ws_file = settings.resolved_workspaces()[0] / "config.json"
        ws_file.write_text('{"mode": "safe"}\n', encoding="utf-8")

        # Exercise /start, /help, /status, /agents, /agent picker & pin, /ask, /tasks, /task, /cancel, /schedule, /health
        uid = 100
        for txt in (
            "/start",
            "/help",
            "/status",
            "/agents",
            "/agent",
            "/agent knowledge search my project documents",
            "/agent clear",
            "/ask Check today's schedule.",
            "Summarize my latest research notes.",
            "Give me a status report of all six agents.",
            "Ask the Computer Agent to organize the specified workspace.",
            "Prepare an email to Rahul explaining the project update.",
            "Ask the agents to collaborate on my research task.",
            "/schedule remind tomorrow 09:00 | Review paper",
            "/schedule",
            "/health",
        ):
            uid += 1
            fake.sent_messages.clear()
            r = centre.telegram_mobile.process_update(_msg_update(uid, txt))
            assert r.get("authorized") is True
            assert len(fake.sent_messages) >= 1

        # Cancel a pending approval task created via Telegram
        uid += 1
        fake.sent_messages.clear()
        res_gated = centre.telegram_mobile.process_update(
            _msg_update(uid, "Modify important file config.json")
        )
        tid = res_gated["task_id"]
        assert res_gated["status"] == "awaiting_approval"
        uid += 1
        centre.telegram_mobile.process_update(_msg_update(uid, f"/task {tid}"))
        assert any(tid in m["text"] for m in fake.sent_messages)
        uid += 1
        centre.telegram_mobile.process_update(_msg_update(uid, f"/cancel {tid}"))
        assert centre.task_manager.get_task(tid).status == TaskStatus.CANCELLED

        # /tasks lists tasks
        uid += 1
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_msg_update(uid, "/tasks"))
        assert any("Recent Tasks" in m["text"] for m in fake.sent_messages)

        # Disabled agent propagates cleanly through Telegram
        centre.agent_registry.set_enabled("knowledge-agent", False)
        uid += 1
        fake.sent_messages.clear()
        res_dis = centre.telegram_mobile.process_update(
            _msg_update(uid, "/agent knowledge list documents")
        )
        assert res_dis["status"] == "failed"
        assert any("disabled" in m["text"].lower() or "not executable" in m["text"].lower() for m in fake.sent_messages)
        centre.agent_registry.set_enabled("knowledge-agent", True)

        # Voice agent TTS + gated unconfigured call attempt reports honestly
        uid += 1
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_msg_update(uid, "voice speak Hello from mobile"))
        assert any("completed" in m["text"].lower() for m in fake.sent_messages)

        # Dashboard API & HTML status do NOT expose token and reflect Telegram activity
        app = create_app(centre)
        with TestClient(app) as client:
            headers = {"Authorization": f"Bearer {settings.operator_token}"}
            r_tg = client.get("/api/telegram/status", headers=headers)
            assert r_tg.status_code == 200
            tg_payload = r_tg.json()["telegram"]
            assert tg_payload["updates_processed_total"] >= 10
            assert TEST_BOT_TOKEN not in r_tg.text

            r_state = client.get("/api/state", headers=headers)
            assert r_state.status_code == 200
            assert "telegram_mobile" in r_state.json()["integrations"]
            assert TEST_BOT_TOKEN not in r_state.text

            r_html = client.get("/")
            assert r_html.status_code == 200
            assert "Telegram Mobile Command Centre" in r_html.text
    finally:
        centre.close()


def test_live_sentinelagent_two_step_approval_email_and_negative_matrix(tmp_path: Path) -> None:
    """Prove 2-step Telegram confirmation + Ed25519 + real HTTP SentinelAgent + grant redemption + outage fail-closed."""
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel-state", port, {"operator-key-1": pub_b64})

    fake = FakeTelegramBotServer()
    settings = _make_settings(
        tmp_path / "pai-live",
        security_mode="http",
        sentinel_base_url=base_url,
        operator_priv=priv,
    )
    centre = PersonalAICommandCentre(settings, telegram_transport=fake.make_transport())
    try:
        # 1. Request outbound email via Telegram -> creates draft + pauses awaiting Stage 1
        r1 = centre.telegram_mobile.process_update(
            _msg_update(200, "Send an email to Rahul about the project update.")
        )
        assert r1["status"] == "awaiting_approval"
        task_id = r1["task_id"]
        trace_id = r1["trace_id"]

        # Must NOT have sent any email yet!
        assert centre.email_provider.list_drafts()[0]["status"] == "draft"
        stage1_msg = next(
            m for m in fake.sent_messages if "STEP 1 OF 2" in m["text"]
        )
        assert trace_id in stage1_msg["text"]
        assert "rahul@example.com" in stage1_msg["text"].lower()
        assert "Project Update" in stage1_msg["text"]

        rev_cb = next(d for _, d in _find_buttons([stage1_msg]) if d.startswith("tg:rev:"))
        rev_tok = rev_cb.split(":", 2)[2]

        # Forged direct Stage 2 confirm before Stage 1 review fails closed
        fake.sent_messages.clear()
        premature = centre.telegram_mobile.process_update(_cb_update(201, f"tg:cnf:{rev_tok}"))
        assert premature.get("ok") is False
        assert centre.email_provider.list_drafts()[0]["status"] == "draft"

        # 2. First confirmation click ([Review Email]) -> sends Step 2 confirmation, still NOT sent!
        fake.sent_messages.clear()
        step1_res = centre.telegram_mobile.process_update(_cb_update(202, rev_cb))
        assert step1_res["ok"] is True
        assert step1_res["stage"] == "stage1_reviewed"
        assert centre.email_provider.list_drafts()[0]["status"] == "draft"

        stage2_msg = next(m for m in fake.sent_messages if "STEP 2 OF 2" in m["text"])
        cnf_cb = next(d for _, d in _find_buttons([stage2_msg]) if d.startswith("tg:cnf:"))

        # Modified arguments between Stage 1 and Stage 2 MUST invalidate confirmation!
        task_now = centre.task_manager.get_task(task_id)
        send_step = next(s for s in task_now.steps if s.tool_name == "email_send")
        # Simulate direct DB tamper on arguments without calling edit_step_arguments
        tampered_steps = [
            s.model_copy(update={"arguments": {"draft_id": "tampered-evil-draft"}})
            if s.id == send_step.id
            else s
            for s in task_now.steps
        ]
        centre.store.save_task(task_now.model_copy(update={"steps": tampered_steps}))
        fake.sent_messages.clear()
        tamper_res = centre.telegram_mobile.process_update(_cb_update(203, cnf_cb))
        assert tamper_res["ok"] is False
        assert "changed" in tamper_res["error"].lower()
        assert centre.email_provider.list_drafts()[0]["status"] == "draft"

        # Now test clean 2-step flow on fresh request -> SentinelAgent Ed25519 + Grant Redeem -> Sent!
        fake.sent_messages.clear()
        r2 = centre.telegram_mobile.process_update(
            _msg_update(204, "Send an email to Rahul about the project update.")
        )
        task2_id = r2["task_id"]
        trace2_id = r2["trace_id"]
        rev_cb2 = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:rev:"))

        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_cb_update(205, rev_cb2))
        cnf_cb2 = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:cnf:"))

        # Concurrent double-tap on [Confirm Approval] -> executes AT MOST ONCE!
        fake.sent_messages.clear()
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(centre.telegram_mobile.process_update, _cb_update(206, cnf_cb2))
            f2 = pool.submit(centre.telegram_mobile.process_update, _cb_update(207, cnf_cb2))
            res_a, res_b = f1.result(), f2.result()

        winners = [r for r in (res_a, res_b) if r.get("ok") is True]
        assert len(winners) == 1
        assert winners[0]["task_status"] == "completed"
        done_task = centre.task_manager.get_task(task2_id)
        assert done_task.status == TaskStatus.COMPLETED
        assert done_task.steps[1].verification["outcome_reported"] is True
        assert any(trace2_id in m["text"] and "COMPLETED" in m["text"] for m in fake.sent_messages)

        # /approve <id> starts Stage 1 review (issues Stage 2 Confirm button, never single-step approves)
        fake.sent_messages.clear()
        r_cmd = centre.telegram_mobile.process_update(
            _msg_update(2080, "Create a folder named TelegramTwoStepDir")
        )
        assert r_cmd["status"] == "awaiting_approval"
        apr_cmd = next(a for a in centre.task_manager.get_task(r_cmd["task_id"]).approvals if a.status == ApprovalStatus.PENDING)
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_msg_update(2081, f"/approve {apr_cmd.id}"))
        assert not (settings.resolved_workspaces()[0] / "TelegramTwoStepDir").exists()
        cnf_cmd = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:cnf:"))
        # Also test wrong operator signing key fails closed against SentinelAgent
        bad_signer = OperatorApprovalSigner(Ed25519PrivateKey.generate(), key_id="untrusted-key")
        orig_signer = centre.approval_manager._operator_signer
        centre.approval_manager._operator_signer = bad_signer
        res_bad_sig = centre.telegram_mobile.process_update(_cb_update(2082, cnf_cmd))
        centre.approval_manager._operator_signer = orig_signer
        assert res_bad_sig["task_status"] == "failed"
        assert not (settings.resolved_workspaces()[0] / "TelegramTwoStepDir").exists()

        # Expired approval blocks Stage 2 confirmation
        fake.sent_messages.clear()
        r_exp = centre.telegram_mobile.process_update(
            _msg_update(2083, "Create a folder named ExpiredDir")
        )
        rev_exp = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:rev:"))
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_cb_update(2084, rev_exp))
        cnf_exp = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:cnf:"))
        t_exp = centre.task_manager.get_task(r_exp["task_id"])
        apr_exp = t_exp.approvals[-1].model_copy(
            update={"expires_at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()}
        )
        centre.store.save_approval(apr_exp)
        res_exp = centre.telegram_mobile.process_update(_cb_update(2085, cnf_exp))
        assert res_exp["ok"] is False
        assert "expired" in res_exp["error"].lower()

        # Replay of confirm token fails
        replay_res = centre.telegram_mobile.process_update(_cb_update(208, cnf_cb2))
        assert replay_res["ok"] is False

        # Matching SentinelAgent audit trail contains trace2_id
        hc = httpx.Client(trust_env=False, timeout=2.0)
        try:
            audit_resp = hc.get(
                f"{base_url}/api/audit",
                headers={"Authorization": f"Bearer {READER_TOK}"},
            )
            assert audit_resp.status_code == 200
            sa_events = [e for e in audit_resp.json().get("audit_trail", []) if e.get("trace_id") == trace2_id]
            assert any(e["event_type"] == "EXTERNAL_ACTION_AUTHORIZATION" and e["decision"] == "ALLOW" for e in sa_events)
            assert any(e["event_type"] == "EXTERNAL_GRANT_REDEMPTION" and e["decision"] == "ALLOW" for e in sa_events)
            assert any(e["event_type"] == "EXTERNAL_ACTION_OUTCOME" and e["outcome"] == "succeeded" for e in sa_events)
        finally:
            hc.close()

        # Rejection at Stage 2 cancels cleanly
        fake.sent_messages.clear()
        r3 = centre.telegram_mobile.process_update(
            _msg_update(209, "Send an important message to team: deploy check")
        )
        rev_cb3 = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:rev:"))
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_cb_update(210, rev_cb3))
        rej_cb3 = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:rej:"))
        rej_res = centre.telegram_mobile.process_update(_cb_update(211, rej_cb3))
        assert rej_res["ok"] is True
        assert rej_res["stage"] == "rejected"
        assert centre.task_manager.get_task(r3["task_id"]).status == TaskStatus.CANCELLED

        # SentinelAgent outage at Stage 2 fails closed (never executes action!)
        _stop_proc(proc)
        fake.sent_messages.clear()
        r4 = centre.telegram_mobile.process_update(
            _msg_update(212, "Create a folder named ShouldFailClosedOnOutage")
        )
        ws_dir = settings.resolved_workspaces()[0] / "ShouldFailClosedOnOutage"
        assert not ws_dir.exists()
        if r4["status"] == "awaiting_approval":
            # Note: delegation fail-closed halts at delegation or authorize when SentinelAgent is down
            rev_btns4 = [d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:rev:")]
            if rev_btns4:
                fake.sent_messages.clear()
                centre.telegram_mobile.process_update(_cb_update(213, rev_btns4[0]))
                cnf4 = next(d for _, d in _find_buttons(fake.sent_messages) if d.startswith("tg:cnf:"))
                res4 = centre.telegram_mobile.process_update(_cb_update(214, cnf4))
                assert res4["task_status"] == "failed"
        else:
            assert r4["status"] == "failed"
        assert not ws_dir.exists()
    finally:
        centre.close()
        _stop_proc(proc)


def test_polling_recovery_rate_limit_notifications_incoming_call_and_restart_preservation(
    tmp_path: Path,
) -> None:
    """Verify polling lifecycle, 429/network backoff recovery, notifications retry, incoming call timeout, and DB preservation."""
    db_file = tmp_path / "persistent_tg.db"
    # Pre-seed an existing task before Telegram polling runs to prove preservation
    pre_store = SQLiteStore(db_file)
    assert "008_telegram_mobile_command_centre" in pre_store.applied_migrations()
    pre_store.close()

    fake = FakeTelegramBotServer()
    fake.get_updates_scripted_errors = [
        httpx.TimeoutException("simulated timeout"),
        (429, {"Retry-After": "1"}, {"ok": False, "description": "Too Many Requests"}),
    ]
    fake.queued_updates = [_msg_update(301, "/status")]

    settings = _make_settings(tmp_path).model_copy(
        update={"db_path": db_file, "telegram_incoming_call_timeout_sec": 0.1}
    )
    centre = PersonalAICommandCentre(settings, telegram_transport=fake.make_transport())
    try:
        # 1. Scripted transient network timeout -> degraded, then 429 -> retry_after, then succeeds
        p1 = centre.telegram_worker.poll_once()
        assert "backoff_sec" in p1
        assert centre.telegram_mobile.status()["status"] == "degraded"

        p2 = centre.telegram_worker.poll_once()
        assert p2["retry_after_sec"] == 1.0

        p3 = centre.telegram_worker.poll_once()
        assert p3["processed"] == 1
        assert any("Personal AI Status:" in m["text"] for m in fake.sent_messages)

        # 2. Scheduled reminder triggers Telegram notification with retry after transient 500
        fake.send_message_scripted_responses = [
            (500, {}, {"ok": False, "description": "Telegram 500"})
        ]
        due_past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        centre.daily_store.create_reminder(title="Submit progress report", remind_at=due_past)
        centre.background_worker.run_once()

        # First flush attempts delivery, hits 500, queues retry_wait cleanly
        f1 = centre.telegram_mobile.flush_notifications()
        assert f1["retried"] == 1

        # Second flush after backoff succeeds
        future = datetime.now(timezone.utc) + timedelta(seconds=10)
        f2 = centre.telegram_mobile.flush_notifications(now_utc=future)
        assert f2["sent"] == 1
        assert any("Submit progress report" in m["text"] for m in fake.sent_messages)

        # 3. Incoming call alerts Telegram and auto-expires safely when unanswered
        fake.sent_messages.clear()
        call_res = centre.telegram_mobile.notify_incoming_call(
            caller="+1-555-0199", call_id="call-999", timeout_sec=0.05
        )
        assert call_res["approval"].status == ApprovalStatus.PENDING
        assert centre.telegram_mobile.flush_notifications()["sent"] >= 1
        assert any("INCOMING PHONE CALL" in m["text"] for m in fake.sent_messages)

        time.sleep(0.08)
        fake.sent_messages.clear()
        expired = centre.telegram_mobile.check_expired_call_approvals()
        assert expired == 1
        assert centre.telegram_mobile.flush_notifications()["sent"] == 1
        assert any("NOT answered" in m["text"] for m in fake.sent_messages)
        assert centre.store.get_approval(call_res["approval"].id).status == ApprovalStatus.EXPIRED
    finally:
        centre.close()

    # 4. Restart with same SQLite DB preserves processed update deduplication & task history
    fake2 = FakeTelegramBotServer()
    fake2.queued_updates = [_msg_update(301, "/status")]
    centre2 = PersonalAICommandCentre(settings, telegram_transport=fake2.make_transport())
    try:
        # Polling recovers offset cleanly and deduplicates update_id 301 across restarts
        assert centre2.telegram_mobile.get_last_offset() == 302
        dup_after_restart = centre2.telegram_mobile.process_update(_msg_update(301, "/status"))
        assert dup_after_restart == {"duplicate": True, "update_id": 301}
        assert len(fake2.sent_messages) == 0

        # Lifespan async start & clean shutdown test while polling enabled
        app = create_app(centre2)
        with TestClient(app):
            time.sleep(0.12)
        assert centre2.telegram_mobile.status()["status"] == "stopped"
    finally:
        centre2.close()


def test_dotenv_end_to_end_telegram_hello_and_restart_no_401(tmp_path: Path, monkeypatch) -> None:
    """Prove provisioned .env files work end-to-end across restarts: Telegram 'hello' -> SentinelAgent -> 200 -> Completed."""
    pai_dir = tmp_path / "pai"
    sa_dir = tmp_path / "sa"
    pai_dir.mkdir()
    sa_dir.mkdir()
    (pai_dir / "workspaces").mkdir()

    shared_api_token = "e2e-shared-sentinel-api-token-0123456"
    port = _free_port()
    (sa_dir / ".env").write_text(
        f"SENTINEL_API_TOKEN={shared_api_token}\n"
        "SENTINEL_ADMIN_TOKEN=e2e-shared-admin-token-0123456\n",
        encoding="utf-8",
    )
    (pai_dir / ".env").write_text(
        "\n".join(
            [
                f"PERSONAL_AI_SENTINEL_API_TOKEN={shared_api_token}",
                f"PERSONAL_AI_SENTINEL_BASE_URL=http://127.0.0.1:{port}",
                "PERSONAL_AI_SECURITY_MODE=mock",
                "PERSONAL_AI_ALLOWED_WORKSPACES=workspaces",
                "PERSONAL_AI_BACKGROUND_WORKERS_ENABLED=false",
                "TELEGRAM_ENABLED=true",
                "TELEGRAM_POLLING_ENABLED=true",
                f"TELEGRAM_BOT_TOKEN={TEST_BOT_TOKEN}",
                f"TELEGRAM_ALLOWED_USER_IDS={AUTH_USER_ID}",
                f"TELEGRAM_ALLOWED_CHAT_IDS={AUTH_CHAT_ID}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    provision_missing_local_credentials(
        personal_ai_dir=pai_dir, sentinelagent_dir=sa_dir, ensure_live_mode=True
    )
    assert validate_local_integration(personal_ai_dir=pai_dir, sentinelagent_dir=sa_dir)["ok"] is True

    # Clear process env keys so both services load strictly from their own .env files!
    for key in list(os.environ.keys()):
        if key.startswith(("SENTINEL_", "PERSONAL_AI_", "TELEGRAM_")):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")

    sa_env = {k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")}
    sa_env["NO_PROXY"] = "127.0.0.1,localhost"

    def spawn_from_dotenv():
        state_dir = sa_dir / ".sentinel-state"
        state_dir.mkdir(parents=True, exist_ok=True)
        log_path = state_dir / "sentinelagent-stdout.log"
        log_file = log_path.open("w", encoding="utf-8")
        proc = subprocess.Popen(
            [
                str(SENTINELAGENT_PYTHON),
                str(SENTINELAGENT_SCRIPT),
                "--env-file",
                str(sa_dir / ".env"),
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
            env=sa_env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
        log_file.close()
        hc = httpx.Client(trust_env=False, timeout=1.0)
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
                    raise RuntimeError(f"SentinelAgent exited ({proc.returncode}): {out}")
                try:
                    r = hc.get(f"http://127.0.0.1:{port}/health")
                    if r.status_code == 200:
                        return proc
                except httpx.RequestError:
                    time.sleep(0.15)
            raise TimeoutError("Timed out waiting for SentinelAgent")
        finally:
            hc.close()

    proc1 = spawn_from_dotenv()
    try:
        settings1 = Settings.from_env(base_dir=pai_dir, env_file=pai_dir / ".env")
        assert settings1.security_mode == "http"
        fake = FakeTelegramBotServer()
        fake.queued_updates = [
            _msg_update(901, "hello"),
            _msg_update(902, "List the files in my authorized workspace"),
        ]
        centre1 = PersonalAICommandCentre(settings1, telegram_transport=fake.make_transport())
        try:
            poll_res = centre1.telegram_worker.poll_once()
            assert poll_res["processed"] == 2
            # Update 901: intentional greeting without spawning a list_workspace task
            assert any("Hello! I am Sentinel Personal AI" in m["text"] for m in fake.sent_messages)
            # Update 902: workspace-list command passes SentinelAgent HTTP Bearer+HMAC and completes
            assert any("COMPLETED" in m["text"] and "computer-agent" in m["text"] for m in fake.sent_messages)
            assert not any("401" in m["text"] for m in fake.sent_messages)
            assert len(centre1.task_manager.list_tasks(limit=10)) == 1
        finally:
            centre1.close()
    finally:
        _stop_proc(proc1)

    # Full restart of BOTH SentinelAgent & Personal AI using same .env and SQLite DBs!
    proc2 = spawn_from_dotenv()
    try:
        for key in list(os.environ.keys()):
            if key.startswith(("SENTINEL_", "PERSONAL_AI_", "TELEGRAM_")):
                monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")

        settings2 = Settings.from_env(base_dir=pai_dir, env_file=pai_dir / ".env")
        fake2 = FakeTelegramBotServer()
        fake2.queued_updates = [
            _msg_update(901, "hello"),
            _msg_update(902, "List the files in my authorized workspace"),
            _msg_update(903, "/status"),
        ]
        centre2 = PersonalAICommandCentre(settings2, telegram_transport=fake2.make_transport())
        try:
            poll_res2 = centre2.telegram_worker.poll_once()
            # Updates 901 & 902 are skipped as duplicates; only 903 runs and sees HEALTHY SentinelAgent
            assert poll_res2["processed"] == 1
            assert any("SentinelAgent (http): HEALTHY" in m["text"] for m in fake2.sent_messages)
        finally:
            centre2.close()
    finally:
        _stop_proc(proc2)


def test_telegram_read_only_task_diagnostics_and_unsupported_explanation(tmp_path: Path) -> None:
    """Verify /tasks failed, read-only NL task history, non-interception of retry/modify, and unsupported explanation."""
    fake = FakeTelegramBotServer()
    settings = _make_settings(tmp_path, security_mode="mock")
    centre = PersonalAICommandCentre(settings, telegram_transport=fake.make_transport())
    try:
        # Seed 2 failed tasks and 6 newer completed tasks so failed tasks sit beyond recent slice.
        failed_ids: list[str] = []
        for idx, msg in enumerate(
            ("Capabilities rejected with status 401", "Workspace boundary blocked"), start=1
        ):
            ts = f"2026-12-11T07:0{idx}:00+00:00"
            t = TaskRecord(
                id=f"task-fail00000{idx}",
                command_text=f"failed command {idx}",
                status=TaskStatus.FAILED,
                selected_agent_id="computer-agent",
                trace_id=f"trace-fail-{idx}",
                error_message=msg,
                created_at=ts,
                updated_at=ts,
                completed_at=ts,
            )
            centre.store.save_task(t)
            failed_ids.append(t.id)

        for idx in range(1, 7):
            ts = f"2026-12-11T18:0{idx}:00+00:00"
            centre.store.save_task(
                TaskRecord(
                    id=f"task-done00000{idx}",
                    command_text=f"completed command {idx}",
                    status=TaskStatus.COMPLETED,
                    selected_agent_id="computer-agent",
                    trace_id=f"trace-done-{idx}",
                    summary=f"Done {idx}",
                    created_at=ts,
                    updated_at=ts,
                    completed_at=ts,
                )
            )

        baseline_count = len(centre.task_manager.list_tasks(limit=100))
        assert baseline_count == 8

        # 1. /tasks failed returns historical failures with trace IDs, timestamps, and error messages
        fake.sent_messages.clear()
        centre.telegram_mobile.process_update(_msg_update(1001, "/tasks failed"))
        failed_txt = "\n".join(m["text"] for m in fake.sent_messages)
        assert "task-fail000002" in failed_txt
        assert "task-fail000001" in failed_txt
        assert "Workspace boundary blocked" in failed_txt
        assert "Capabilities rejected with status 401" in failed_txt
        assert len(centre.task_manager.list_tasks(limit=100)) == baseline_count

        # 2. NL diagnostic queries are strictly read-only (zero TaskRecords created!)
        for uid, prompt in enumerate(
            (
                "Show my recent tasks.",
                "Show my failed tasks.",
                "Explain why my last task failed.",
                "Show the five most recent failed tasks, including their error messages, agents, and execution steps. Do not retry or modify anything.",
                f"Show details of task ID {failed_ids[0]}.",
            ),
            start=1010,
        ):
            fake.sent_messages.clear()
            r = centre.telegram_mobile.process_update(_msg_update(uid, prompt))
            assert r.get("read_only") is True
            assert len(fake.sent_messages) >= 1
        assert len(centre.task_manager.list_tasks(limit=100)) == baseline_count
        assert any("Capabilities rejected with status 401" in m["text"] for m in fake.sent_messages)

        # 3. Retry/modify requests must NOT be intercepted as read-only diagnostics
        for uid_offset, retry_cmd in enumerate(
            ("Retry my failed tasks", "Show failed tasks and retry them"), start=1020
        ):
            fake.sent_messages.clear()
            retry_res = centre.telegram_mobile.process_update(_msg_update(uid_offset, retry_cmd))
            assert retry_res.get("read_only") is not True
            assert retry_res["status"] == "failed"
            assert any("Unsupported Request" in m["text"] for m in fake.sent_messages)
        # Historical failed tasks remain untouched
        assert centre.task_manager.get_task("task-fail000001").status == TaskStatus.FAILED
        assert len(centre.task_manager.list_tasks(limit=100)) == baseline_count + 2

        # 4. Completely unrelated request returns clear unsupported explanation (never list_workspace)
        fake.sent_messages.clear()
        unk_res = centre.telegram_mobile.process_update(_msg_update(1025, "Book a flight to Mars"))
        assert unk_res["status"] == "failed"
        unk_txt = "\n".join(m["text"] for m in fake.sent_messages)
        assert "Unsupported Request" in unk_txt
        assert "list_workspace" not in unk_txt
    finally:
        centre.close()


def test_workspace_results_in_telegram_reply(tmp_path: Path) -> None:
    fake = FakeTelegramBotServer()
    settings = _make_settings(tmp_path, security_mode="mock")
    centre = PersonalAICommandCentre(settings, telegram_transport=fake.make_transport())
    try:
        root = settings.resolved_workspaces()[0]
        bot = centre.telegram_mobile

        def listing(uid: int) -> str:
            bot.process_update(_msg_update(uid, "List the files in my authorized workspace"))
            return fake.sent_messages[-1]["text"]

        assert "No visible items" in listing(901)
        (root / "TaskManager").mkdir()
        (root / "TelegramLiveDemo").mkdir()
        (root / "notes.txt").touch()
        text = listing(902)
        assert "2 folders · 1 file" in text
        assert "📁 TaskManager" in text and "📁 TelegramLiveDemo" in text
        assert "📄 notes.txt" in text and str(root) not in text
        assert "COMPLETED" in text and "Trace:" in text
        for i in range(20):
            (root / f"report-{i}.txt").touch()
        assert "… and 8 more items" in listing(903)
        task = centre.task_manager.list_tasks(limit=1)[0]
        assert "Output:" in bot.format_task_summary(task, detailed=True)
        step = task.steps[0]
        step.output = {"entries": [{"name": f"{settings.operator_token}\nspoof", "is_dir": False}]}
        reply = bot.format_task_summary(task)
        assert settings.operator_token not in reply and "\nspoof" not in reply
        step.tool_name = "create_directory"
        step.output = {"relative_path": "Demo"}
        step.verification = {"newly_created": True}
        assert "📁 Demo" in bot.format_task_summary(task)
        task.status = TaskStatus.AWAITING_APPROVAL
        assert "Folder created" not in bot.format_task_summary(task)
    finally:
        centre.close()

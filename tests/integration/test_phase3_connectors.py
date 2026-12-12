"""Phase 3 connector reliability & security integration tests (Gmail, Microsoft Graph, Telegram)."""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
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

from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.computer.executor import WorkspaceBoundaryError
from personal_ai.integrations.email.providers import GmailOAuthProvider, MicrosoftGraphEmailProvider
from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorPermissionError,
    ConnectorRateLimitError,
    ConnectorResponseError,
    ConnectorTransientError,
)
from personal_ai.integrations.messaging.providers import (
    MessagingRateLimitError,
    MessagingTransientError,
    TelegramBotProvider,
)
from personal_ai.schemas.tasks import ApprovalStatus, ExecutionPlan, PlannedStep, TaskStatus

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / (
    "Scripts/python.exe" if os.name == "nt" else "bin/python"
)
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

ALL_RUNTIME_SECRETS = {
    "runtime-command-centre": "p3-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "p3-ca-secret-0123456789abcdef",
    "runtime-email-agent": "p3-em-secret-0123456789abcdef",
    "runtime-messaging-agent": "p3-ms-secret-0123456789abcdef",
    "runtime-daily-agent": "p3-da-secret-0123456789abcdef",
    "runtime-knowledge-agent": "p3-kb-secret-0123456789abcdef",
    "runtime-voice-agent": "p3-vc-secret-0123456789abcdef",
    "runtime-executor": "p3-ex-secret-0123456789abcdef",
}
READER_TOK = "p3-live-reader-token"
ADMIN_TOK = "p3-live-admin-token"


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
        "db_path": tmp_path / "phase3.db",
        "secrets_vault_path": tmp_path / "vault.json",
        "allowed_workspaces": (ws,),
        "operator_token": "p3-op-token-1234",
        "security_mode": "mock",
        "model_provider": "mock",
        "background_workers_enabled": False,
        "gmail_client_id": "gmail-cid",
        "gmail_client_secret": "gmail-secret-super-sensitive",
        "microsoft_client_id": "ms-cid",
        "microsoft_client_secret": "ms-secret-super-sensitive",
        "microsoft_tenant_id": "common",
        "telegram_bot_token": "987654321:AAFakeTelegramSecretTokenXYZ",
        "telegram_webhook_secret": "tg-wh-secret-p3",
    }
    params.update(extra)
    return Settings(**params)


def test_gmail_oauth_lifecycle_hydration_drafts_attachments_and_errors(tmp_path: Path) -> None:
    """Mocked HTTP tests covering Gmail OAuth, refresh, read, send idempotency, attachments, and error modes."""
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    (ws / "attach.txt").write_text("Quarterly metrics", encoding="utf-8")

    state = {
        "token": "gm-access-1",
        "send_calls": 0,
        "refresh_calls": 0,
        "mode": "ok",  # ok | force_401 | bad_refresh | 403 | 429_long | 429_short_once | 500 | malformed | timeout
        "short_429_done": False,
    }
    raw_body = base64.urlsafe_b64encode(b"Please review the attached report.").decode("ascii").rstrip("=")
    att_bytes = b"PDF-BYTES-CONTENT"
    att_b64 = base64.urlsafe_b64encode(att_bytes).decode("ascii").rstrip("=")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            body_text = request.content.decode("utf-8")
            if "grant_type=authorization_code" in body_text:
                return httpx.Response(
                    200,
                    json={
                        "access_token": "gm-access-1",
                        "refresh_token": "gm-refresh-1",
                        "expires_in": 3600,
                    },
                )
            if "grant_type=refresh_token" in body_text:
                state["refresh_calls"] += 1
                if state["mode"] == "bad_refresh":
                    return httpx.Response(400, json={"error": "invalid_grant", "error_description": "Token expired/revoked"})
                state["token"] = "gm-access-refreshed"
                state["mode"] = "ok"
                return httpx.Response(200, json={"access_token": state["token"], "expires_in": 3600})

        if state["mode"] == "force_401":
            state["mode"] = "ok"
            return httpx.Response(401, json={"error": {"message": "Invalid Credentials"}})
        if state["mode"] == "403":
            return httpx.Response(403, json={"error": {"message": "Insufficient Permission"}})
        if state["mode"] == "429_long":
            return httpx.Response(429, headers={"Retry-After": "12"})
        if state["mode"] == "429_short_once" and not state["short_429_done"]:
            state["short_429_done"] = True
            return httpx.Response(429, headers={"Retry-After": "0.05"})
        if state["mode"] == "500":
            return httpx.Response(503, json={"error": {"message": "Backend Error"}})
        if state["mode"] == "timeout":
            raise httpx.ReadTimeout("Gmail timed out", request=request)
        if state["mode"] == "malformed":
            return httpx.Response(200, content=b"not-valid-json{{{")

        if request.url.path.endswith("/users/me/messages") and request.method == "GET":
            return httpx.Response(200, json={"messages": [{"id": "m-100", "threadId": "th-1"}]})
        if request.url.path.endswith("/users/me/messages/m-100") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "m-100",
                    "threadId": "th-1",
                    "labelIds": ["INBOX", "UNREAD"],
                    "snippet": "Please review",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "alice@example.com"},
                            {"name": "To", "value": "me@example.com"},
                            {"name": "Subject", "value": "Project report"},
                            {"name": "Date", "value": "2026-12-08T10:00:00Z"},
                        ],
                        "parts": [
                            {"mimeType": "text/plain", "body": {"data": raw_body}},
                            {"filename": "spec.pdf", "mimeType": "application/pdf", "body": {"attachmentId": "att-1", "size": len(att_bytes)}},
                        ],
                    },
                },
            )
        if request.url.path.endswith("/users/me/messages/m-100/attachments/att-1"):
            return httpx.Response(200, json={"size": len(att_bytes), "data": att_b64})
        if request.url.path.endswith("/users/me/drafts") and request.method == "POST":
            return httpx.Response(200, json={"id": "gd-1", "message": {"id": "gm-msg-1"}})
        if request.url.path.endswith("/users/me/drafts") and request.method == "GET":
            return httpx.Response(200, json={"drafts": [{"id": "gd-1"}]})
        if request.url.path.endswith("/users/me/drafts/send") and request.method == "POST":
            state["send_calls"] += 1
            return httpx.Response(200, json={"id": "sent-gm-99", "labelIds": ["SENT"]})
        if request.url.path.endswith("/users/me/messages/m-100/modify") and request.method == "POST":
            return httpx.Response(200, json={"id": "m-100", "labelIds": ["INBOX", "STARRED"]})
        return httpx.Response(404, json={"error": {"message": "Not found"}})

    settings = _settings(tmp_path, email_provider="gmail")
    centre = PersonalAICommandCentre(settings)
    gmail = GmailOAuthProvider(
        settings,
        centre.store,
        centre.secret_store,
        transport=httpx.MockTransport(handler),
        auth_transport=httpx.MockTransport(handler),
        allowed_workspaces=(ws,),
        max_retry_sleep_sec=0.2,
    )
    try:
        # 1. Code exchange + encrypted vault + read hydration
        exch = gmail.exchange_code("auth-code-123", account_label="alice@gmail.test")
        assert exch["connected"] is True
        assert gmail.status()["token_expired"] is False
        msgs = gmail.list_messages(limit=10)
        assert len(msgs) == 1
        assert msgs[0]["sender"] == "alice@example.com"
        assert msgs[0]["attachments"][0]["name"] == "spec.pdf"
        assert "Please review the attached report." in msgs[0]["body_text"]

        # 2. Expired token -> proactive refresh works seamlessly
        tok = centre.secret_store.get_secret("oauth:gmail:default") or {}
        tok["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        centre.secret_store.set_secret("oauth:gmail:default", tok)
        assert gmail._access_token() == "gm-access-refreshed"
        assert state["refresh_calls"] == 1

        # 3. 401 triggers refresh + retry once on read
        state["mode"] = "force_401"
        assert len(gmail.search_messages(query="report", unread_only=True)) == 1
        assert state["refresh_calls"] == 2

        # 4. CRLF header injection & workspace traversal on attachments blocked
        with pytest.raises(ValueError, match="control/newline"):
            gmail.create_draft(to=["bob@example.com\r\nBcc: evil@attacker.test"], subject="Hi", body="Body")
        with pytest.raises(WorkspaceBoundaryError):
            gmail.create_draft(to=["bob@example.com"], subject="Hi", body="Body", attachments=["../outside.txt"])

        draft = gmail.create_draft(to=["bob@example.com"], cc=["carol@example.com"], subject="OK", body="See file", attachments=["attach.txt"])
        assert draft["id"] == "gd-1"
        assert len(gmail.list_drafts()) == 1

        # 5. Send + SQLite duplicate-send idempotency protection
        sent1 = gmail.send_draft("gd-1")
        sent2 = gmail.send_draft("gd-1")
        assert sent1["sent"] is True and sent1["external_id"] == "sent-gm-99"
        assert sent2["sent"] is True and sent2["idempotent"] is True
        assert state["send_calls"] == 1

        # 6. Attachment download + workspace boundary enforcement
        with pytest.raises(WorkspaceBoundaryError):
            gmail.download_attachment("m-100", "spec.pdf", destination_rel="../escape.pdf", allowed_workspaces=(ws,))
        att_res = gmail.download_attachment("m-100", "spec.pdf", destination_rel="downloads/spec.pdf", allowed_workspaces=(ws,))
        assert att_res["saved"] is True
        assert (ws / "downloads" / "spec.pdf").read_bytes() == att_bytes
        with pytest.raises(FileNotFoundError):
            gmail.download_attachment("m-100", "missing.pdf", destination_rel="downloads/missing.pdf", allowed_workspaces=(ws,))

        # 7. Short 429 auto-retry on GET, long 429 raises ConnectorRateLimitError, 403/500/timeout/malformed/bad_refresh
        state["mode"] = "429_short_once"
        assert len(gmail.list_messages()) == 1
        state["mode"] = "429_long"
        with pytest.raises(ConnectorRateLimitError) as rl:
            gmail.list_messages()
        assert rl.value.retry_after_seconds == pytest.approx(12.0)

        state["mode"] = "403"
        with pytest.raises(ConnectorPermissionError):
            gmail.list_messages()
        state["mode"] = "500"
        with pytest.raises(ConnectorTransientError):
            gmail.list_messages()
        state["mode"] = "timeout"
        with pytest.raises(ConnectorTransientError):
            gmail.list_messages()
        state["mode"] = "malformed"
        with pytest.raises(ConnectorResponseError):
            gmail.list_messages()

        state["mode"] = "bad_refresh"
        with pytest.raises(ConnectorAuthenticationError):
            gmail.refresh_access_token()
        assert "gmail-secret-super-sensitive" not in centre.store.list_provider_connections(agent_id="email-agent")[0]["status"]
    finally:
        gmail.close()
        centre.close()


def test_microsoft_graph_oauth_refresh_drafts_attachments_permissions_and_errors(tmp_path: Path) -> None:
    """Mocked HTTP tests for Microsoft Graph OAuth, refresh, search, drafts, attachments, and 403/429/5xx."""
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    (ws / "brief.txt").write_text("Graph brief", encoding="utf-8")

    state = {
        "token": "ms-access-1",
        "send_calls": 0,
        "mode": "ok",
        "categories": ["Work"],
    }
    att_payload = b"GRAPH-ATTACHMENT-DATA"
    att_b64 = base64.b64encode(att_payload).decode("ascii")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            body_text = request.content.decode("utf-8")
            if "grant_type=authorization_code" in body_text:
                return httpx.Response(200, json={"access_token": "ms-access-1", "refresh_token": "ms-refresh-1", "expires_in": 3600})
            if "grant_type=refresh_token" in body_text:
                if state["mode"] == "bad_refresh":
                    return httpx.Response(400, json={"error": "invalid_grant"})
                state["token"] = "ms-access-2"
                state["mode"] = "ok"
                return httpx.Response(200, json={"access_token": "ms-access-2", "refresh_token": "ms-refresh-2", "expires_in": 3600})

        auth = request.headers.get("Authorization", "")
        if state["mode"] == "force_401" and auth != "Bearer ms-access-2":
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken"}})
        if state["mode"] == "403":
            return httpx.Response(403, json={"error": {"code": "ErrorAccessDenied"}})
        if state["mode"] == "429":
            return httpx.Response(429, headers={"Retry-After": "9"})
        if state["mode"] == "500":
            return httpx.Response(502)
        if state["mode"] == "timeout":
            raise httpx.ConnectTimeout("Graph connect timeout", request=request)
        if state["mode"] == "malformed_list":
            return httpx.Response(200, json={"value": "not-a-list"})

        if request.url.path.endswith("/me/messages") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "ms-msg-1",
                            "conversationId": "ms-conv-1",
                            "from": {"emailAddress": {"address": "dean@university.example"}},
                            "toRecipients": [{"emailAddress": {"address": "student@university.example"}}],
                            "subject": "Urgent review",
                            "bodyPreview": "Please confirm",
                            "body": {"contentType": "Text", "content": "Please confirm deadline."},
                            "categories": state["categories"],
                            "isRead": False,
                            "importance": "high",
                            "hasAttachments": True,
                            "receivedDateTime": "2026-12-08T11:00:00Z",
                        }
                    ]
                },
            )
        if request.url.path.endswith("/me/messages") and request.method == "POST":
            return httpx.Response(201, json={"id": "ms-draft-1", "subject": "Reply"})
        if request.url.path.endswith("/me/mailFolders/Drafts/messages") and request.method == "GET":
            return httpx.Response(200, json={"value": [{"id": "ms-draft-1"}]})
        if request.url.path.endswith("/me/messages/ms-draft-1/send") and request.method == "POST":
            state["send_calls"] += 1
            return httpx.Response(202, content=b"")  # Graph returns 202 Accepted with empty body
        if request.url.path.endswith("/me/messages/ms-msg-1") and request.method == "GET":
            return httpx.Response(200, json={"id": "ms-msg-1", "categories": state["categories"]})
        if request.url.path.endswith("/me/messages/ms-msg-1") and request.method == "PATCH":
            payload = json.loads(request.content.decode("utf-8"))
            state["categories"] = payload["categories"]
            return httpx.Response(200, json={"id": "ms-msg-1", "categories": state["categories"]})
        if request.url.path.endswith("/me/messages/ms-msg-1/attachments"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.fileAttachment",
                            "name": "syllabus.pdf",
                            "contentBytes": att_b64,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    settings = _settings(tmp_path, email_provider="microsoft")
    centre = PersonalAICommandCentre(settings)
    graph = MicrosoftGraphEmailProvider(
        settings,
        centre.store,
        centre.secret_store,
        transport=httpx.MockTransport(handler),
        auth_transport=httpx.MockTransport(handler),
        allowed_workspaces=(ws,),
        max_retry_sleep_sec=0.1,
    )
    try:
        assert "login.microsoftonline.com/common/oauth2/v2.0/authorize" in graph.build_authorization_url(state="s1")
        with pytest.raises(ConnectorAuthenticationError):
            graph.list_messages()

        graph.exchange_code("ms-code-123", account_label="student@university.example")
        msgs = graph.list_messages(limit=5)
        assert len(msgs) == 1
        assert msgs[0]["sender"] == "dean@university.example"
        assert msgs[0]["is_unread"] is True

        # 401 triggers refresh + retry
        state["mode"] = "force_401"
        found = graph.search_messages(query='Urgent "review"', unread_only=True)
        assert len(found) == 1

        # Category label update preserves existing categories
        updated_cats = graph.manage_label("ms-msg-1", add_label="FollowUp")
        assert updated_cats["categories"] == ["Work", "FollowUp"]

        # Draft with attachment + 202 Accepted send + duplicate send guard
        draft = graph.create_draft(to=["dean@university.example"], cc=["ta@university.example"], subject="Reply", body="Done", attachments=["brief.txt"])
        assert draft["id"] == "ms-draft-1"
        s1 = graph.send_draft("ms-draft-1")
        s2 = graph.send_draft("ms-draft-1")
        assert s1["sent"] is True
        assert s2["idempotent"] is True
        assert state["send_calls"] == 1

        # Attachment fetch & boundary checks
        att = graph.download_attachment("ms-msg-1", "syllabus.pdf", destination_rel="inbox/syllabus.pdf", allowed_workspaces=(ws,))
        assert att["saved"] is True
        assert (ws / "inbox" / "syllabus.pdf").read_bytes() == att_payload

        # Error matrix: 403 insufficient scopes, 429 Retry-After, 502, timeout, malformed value
        state["mode"] = "403"
        with pytest.raises(ConnectorPermissionError):
            graph.send_draft("ms-draft-new")
        state["mode"] = "429"
        with pytest.raises(ConnectorRateLimitError) as rl:
            graph.list_messages()
        assert rl.value.retry_after_seconds == pytest.approx(9.0)
        state["mode"] = "500"
        with pytest.raises(ConnectorTransientError):
            graph.list_messages()
        state["mode"] = "timeout"
        with pytest.raises(ConnectorTransientError):
            graph.list_messages()
        state["mode"] = "malformed_list"
        with pytest.raises(ConnectorResponseError):
            graph.list_messages()
    finally:
        graph.close()
        centre.close()


def test_telegram_validation_token_redaction_errors_idempotency_and_retries(tmp_path: Path) -> None:
    """Mocked HTTP tests for Telegram token validation, scrubbing, chat validation, errors, and idempotency."""
    state = {"mode": "ok", "send_calls": 0}
    bot_secret = "987654321:AAFakeTelegramSecretTokenXYZ"

    def handler(request: httpx.Request) -> httpx.Response:
        if state["mode"] == "401":
            return httpx.Response(401, json={"ok": False, "description": "Unauthorized"})
        if state["mode"] == "403":
            return httpx.Response(403, json={"ok": False, "description": "Forbidden: bot was blocked by the user"})
        if state["mode"] == "429":
            return httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 7}})
        if state["mode"] == "500":
            return httpx.Response(502, content=b"Bad Gateway")
        if state["mode"] == "timeout":
            raise httpx.ReadTimeout(f"Timeout calling {request.url}", request=request)
        if state["mode"] == "ok_false":
            return httpx.Response(200, json={"ok": False, "description": "Bad payload"})
        if state["mode"] == "missing_id":
            return httpx.Response(200, json={"ok": True, "result": {}})

        if request.url.path.endswith("/getMe"):
            return httpx.Response(200, json={"ok": True, "result": {"id": 987654321, "username": "sentinel_test_bot"}})
        if request.url.path.endswith("/sendMessage"):
            state["send_calls"] += 1
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 4201}})
        return httpx.Response(404)

    settings = _settings(tmp_path, messaging_provider="telegram", telegram_bot_token=bot_secret)
    centre = PersonalAICommandCentre(settings)
    tg = TelegramBotProvider(settings, centre.store, transport=httpx.MockTransport(handler))
    try:
        # 1. Verify bot & webhook signature
        me = tg.verify_bot()
        assert me["username"] == "sentinel_test_bot"
        assert tg.verify_webhook(headers={"X-Telegram-Bot-Api-Secret-Token": "tg-wh-secret-p3"}) is True
        assert tg.verify_webhook(headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"}) is False

        # 2. Recipient & text validation BEFORE network call
        for bad_chat in ("", "   ", "tg-chat-invalid name", "101\r\n", "@ab"):
            with pytest.raises(ValueError):
                tg.send_message(conversation_id=bad_chat, text="Hello", idempotency_key="ik-bad")
        with pytest.raises(ValueError):
            tg.send_message(conversation_id="tg-chat-101", text="x" * 4097, idempotency_key="ik-long")
        assert state["send_calls"] == 0

        # 3. Successful send + local SQLite idempotency deduplication
        r1 = tg.send_message(conversation_id="-1001234567890", text="Alert ok", idempotency_key="ik-tg-1")
        r2 = tg.send_message(conversation_id="-1001234567890", text="Alert ok", idempotency_key="ik-tg-1")
        assert r1["sent"] is True and r1["external_message_id"] == "4201"
        assert r2["sent"] is True and r2["idempotent"] is True
        assert state["send_calls"] == 1

        # 4. Token scrubbing & typed error modes
        state["mode"] = "timeout"
        with pytest.raises(MessagingTransientError) as exc_to:
            tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key="ik-tg-to")
        assert bot_secret not in str(exc_to.value)

        state["mode"] = "401"
        with pytest.raises(ConnectorAuthenticationError) as exc_401:
            tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key="ik-tg-401")
        assert bot_secret not in str(exc_401.value)

        state["mode"] = "403"
        with pytest.raises(ConnectorPermissionError):
            tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key="ik-tg-403")

        state["mode"] = "429"
        with pytest.raises(MessagingRateLimitError) as exc_429:
            tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key="ik-tg-429")
        assert exc_429.value.retry_after_seconds == pytest.approx(7.0)

        state["mode"] = "500"
        with pytest.raises(MessagingTransientError):
            tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key="ik-tg-500")

        for bad_mode in ("ok_false", "missing_id"):
            state["mode"] = bad_mode
            with pytest.raises(ConnectorResponseError):
                tg.send_message(conversation_id="tg-chat-101", text="Ping", idempotency_key=f"ik-{bad_mode}")
    finally:
        tg.close()
        centre.close()


def test_live_sentinelagent_gates_gmail_graph_and_telegram_end_to_end(tmp_path: Path) -> None:
    """Local SentinelAgent HTTP integration: verifies Ed25519 grants, denials, outage fail-closed, and audit traces."""
    priv_b64, pub_keys = _ephemeral_operator_keypair()
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel_state", port, pub_keys)
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)

    counts = {"gmail_send": 0, "tg_send": 0}
    att_bytes = b"SIGNED-ATTACHMENT-CONTENT"
    att_b64 = base64.urlsafe_b64encode(att_bytes).decode("ascii")

    def gmail_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/users/me/drafts") and request.method == "POST":
            return httpx.Response(200, json={"id": "live-gd-1"})
        if request.url.path.endswith("/users/me/drafts/send") and request.method == "POST":
            counts["gmail_send"] += 1
            return httpx.Response(200, json={"id": "live-sent-1"})
        if request.url.path.endswith("/users/me/messages/m-live-1") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "m-live-1",
                    "payload": {
                        "parts": [
                            {"filename": "contract.txt", "body": {"attachmentId": "att-live-1", "size": len(att_bytes)}}
                        ]
                    },
                },
            )
        if request.url.path.endswith("/users/me/messages/m-live-1/attachments/att-live-1"):
            return httpx.Response(200, json={"size": len(att_bytes), "data": att_b64})
        return httpx.Response(404)

    def tg_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sendMessage"):
            counts["tg_send"] += 1
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 8801}})
        return httpx.Response(404)

    settings = _settings(
        tmp_path,
        security_mode="http",
        sentinel_base_url=base_url,
        sentinel_api_token=READER_TOK,
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
        operator_private_key_b64=priv_b64,
        email_provider="gmail",
        messaging_provider="telegram",
    )
    centre = PersonalAICommandCentre(settings)
    gmail = GmailOAuthProvider(
        settings,
        centre.store,
        centre.secret_store,
        transport=httpx.MockTransport(gmail_handler),
        allowed_workspaces=(ws,),
    )
    tg = TelegramBotProvider(settings, centre.store, transport=httpx.MockTransport(tg_handler))
    centre.email_provider = gmail
    centre.agents["email-agent"].provider = gmail  # type: ignore[attr-defined]
    centre.messaging_provider = tg
    centre.agents["messaging-agent"].provider = tg  # type: ignore[attr-defined]

    try:
        centre.secret_store.set_secret(
            "oauth:gmail:default",
            {"access_token": "live-gm-tok", "refresh_token": "live-gm-ref"},
        )

        # 1. Approved Gmail send + attachment download through real SentinelAgent HTTP
        def _build_email_plan(tag: str) -> ExecutionPlan:
            return ExecutionPlan(
                plan_id=f"plan-p3-gmail-{tag}",
                command_text="Draft and send email via Gmail and save contract.txt",
                intent_summary="Gmail draft, gated send, and attachment save",
                selected_agent_id="email-agent",
                steps=[
                    PlannedStep(
                        step_id=f"s-draft-{tag}",
                        step_index=0,
                        title="Create Gmail draft",
                        agent_id="email-agent",
                        tool_name="email_draft_reply",
                        operation="draft",
                        target_resource="prof@example.com",
                        arguments={"to": ["prof@example.com"], "subject": "Update", "body": "Ready"},
                    ),
                    PlannedStep(
                        step_id=f"s-send-{tag}",
                        step_index=1,
                        title="Send Gmail draft",
                        agent_id="email-agent",
                        tool_name="email_send",
                        operation="send",
                        target_resource="prof@example.com",
                        arguments={"draft_id": f"{{{{step:s-draft-{tag}.draft_id}}}}"},
                        requires_approval=True,
                    ),
                    PlannedStep(
                        step_id=f"s-att-{tag}",
                        step_index=2,
                        title="Download Gmail attachment",
                        agent_id="email-agent",
                        tool_name="email_download_attachment",
                        operation="attachment",
                        target_resource="downloads/contract.txt",
                        arguments={
                            "message_id": "m-live-1",
                            "attachment_name": "contract.txt",
                            "destination": "downloads/contract.txt",
                        },
                        requires_approval=True,
                    ),
                ],
            )

        t_mail = centre.task_manager.create_task(command_text="Gmail flow", plan=_build_email_plan("1"))
        paused_mail = centre.orchestrator.run_task(t_mail.id, execute=True)
        assert paused_mail.status == TaskStatus.AWAITING_APPROVAL
        assert counts["gmail_send"] == 0

        # Rejecting approval NEVER sends
        rej_dec, rej_task = centre.approve_request(paused_mail.approvals[0].id, approve=False)
        assert rej_dec.status == ApprovalStatus.REJECTED
        assert rej_task is not None and rej_task.status == TaskStatus.CANCELLED
        assert counts["gmail_send"] == 0

        # Create & approve full Gmail flow
        t_mail2 = centre.task_manager.create_task(command_text="Gmail flow 2", plan=_build_email_plan("2"))
        cur = centre.orchestrator.run_task(t_mail2.id, execute=True)
        for _ in range(4):
            if cur.status != TaskStatus.AWAITING_APPROVAL:
                break
            pending = [a for a in cur.approvals if a.status == ApprovalStatus.PENDING]
            assert pending
            _, cur = centre.approve_request(pending[0].id, approve=True)
            assert cur is not None
        assert cur.status == TaskStatus.COMPLETED
        assert counts["gmail_send"] == 1
        assert (ws / "downloads" / "contract.txt").read_bytes() == att_bytes

        # 2. Approved Telegram send through real SentinelAgent HTTP + trace correlation
        tg_task = centre.submit_command("Send message on Telegram: Phase 3 verified", execute=True)
        assert tg_task.status == TaskStatus.AWAITING_APPROVAL
        assert counts["tg_send"] == 0
        _, tg_done = centre.approve_request(tg_task.approvals[0].id, approve=True)
        assert tg_done is not None and tg_done.status == TaskStatus.COMPLETED
        assert counts["tg_send"] == 1

        # Verify matching trace IDs in SentinelAgent /api/audit and no leaked tokens
        r_audit = httpx.get(
            f"{base_url}/api/audit",
            headers={"Authorization": f"Bearer {READER_TOK}"},
            timeout=2.0,
        )
        assert r_audit.status_code == 200
        sa_rows = r_audit.json()["audit_trail"]
        assert any(r.get("trace_id") == tg_task.trace_id and r.get("event_type") == "EXTERNAL_ACTION_OUTCOME" for r in sa_rows)
        assert "live-gm-tok" not in r_audit.text
        assert settings.telegram_bot_token not in r_audit.text

        # 2b. Approved Microsoft Graph draft + send through real SentinelAgent HTTP
        ms_counts = {"send": 0}

        def ms_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/me/messages") and request.method == "POST":
                return httpx.Response(201, json={"id": "ms-live-draft-1"})
            if request.url.path.endswith("/me/messages/ms-live-draft-1/send") and request.method == "POST":
                ms_counts["send"] += 1
                return httpx.Response(202, content=b"")
            return httpx.Response(404)

        ms_graph = MicrosoftGraphEmailProvider(
            settings,
            centre.store,
            centre.secret_store,
            transport=httpx.MockTransport(ms_handler),
            allowed_workspaces=(ws,),
        )
        centre.secret_store.set_secret(
            "oauth:microsoft:default",
            {"access_token": "live-ms-tok", "refresh_token": "live-ms-ref"},
        )
        centre.agents["email-agent"].provider = ms_graph  # type: ignore[attr-defined]
        ms_plan = ExecutionPlan(
            plan_id="plan-p3-ms",
            command_text="Draft and send email via Microsoft Graph",
            intent_summary="Graph draft and gated send",
            selected_agent_id="email-agent",
            steps=[
                PlannedStep(
                    step_id="ms-draft",
                    step_index=0,
                    title="Create Graph draft",
                    agent_id="email-agent",
                    tool_name="email_draft_reply",
                    operation="draft",
                    target_resource="dean@example.com",
                    arguments={"to": ["dean@example.com"], "subject": "Update", "body": "Ready"},
                ),
                PlannedStep(
                    step_id="ms-send",
                    step_index=1,
                    title="Send Graph draft",
                    agent_id="email-agent",
                    tool_name="email_send",
                    operation="send",
                    target_resource="dean@example.com",
                    arguments={"draft_id": "{{step:ms-draft.draft_id}}"},
                    requires_approval=True,
                ),
            ],
        )
        t_ms = centre.task_manager.create_task(command_text="MS Graph flow", plan=ms_plan)
        p_ms = centre.orchestrator.run_task(t_ms.id, execute=True)
        assert p_ms.status == TaskStatus.AWAITING_APPROVAL and ms_counts["send"] == 0
        _, done_ms = centre.approve_request(p_ms.approvals[0].id, approve=True)
        ms_graph.close()
        assert done_ms is not None and done_ms.status == TaskStatus.COMPLETED
        assert ms_counts["send"] == 1

        # 3. SentinelAgent outage MUST fail closed (both pre-approval delegation and post-approval dispatch)
        outage_pre = centre.submit_command("Send message on Telegram: Pending before outage", execute=True)
        assert outage_pre.status == TaskStatus.AWAITING_APPROVAL
        _stop_proc(proc)
        _, outage_res = centre.approve_request(outage_pre.approvals[0].id, approve=True)
        assert outage_res is not None and outage_res.status == TaskStatus.FAILED
        outage_new = centre.submit_command("Send message on Telegram: Should block on outage", execute=True)
        assert outage_new.status == TaskStatus.FAILED
        assert counts["tg_send"] == 1  # Unchanged: NEVER sent during SentinelAgent outage
    finally:
        gmail.close()
        tg.close()
        centre.close()
        _stop_proc(proc)

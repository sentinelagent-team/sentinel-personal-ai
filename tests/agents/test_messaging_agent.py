"""Tests for Messaging Agent, Telegram sandbox, webhook verification, and send gating."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.messaging.providers import WhatsAppBusinessProvider
from personal_ai.schemas.tasks import ApprovalStatus, TaskStatus


def _settings(tmp_path: Path, **extra) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "msg_test.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="msg-op-token-1234",
        telegram_webhook_secret="tg-wh-secret-42",
        security_mode="mock",
        model_provider="mock",
        **extra,
    )


def test_messaging_conversations_webhook_and_gated_send(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    client = TestClient(create_app(centre))
    headers = {"Authorization": f"Bearer {settings.operator_token}"}

    # Read & summarize Telegram sandbox
    convs = client.get("/api/messaging/conversations", headers=headers)
    assert convs.status_code == 200
    assert convs.json()["count"] >= 1

    # Webhook rejects missing/bad secret
    bad_wh = client.post(
        "/api/messaging/telegram/webhook",
        json={"update_id": 1001, "message": {"chat": {"id": "101"}, "from": {"username": "bob"}, "text": "Hi"}},
    )
    assert bad_wh.status_code == 403

    good_wh = client.post(
        "/api/messaging/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "tg-wh-secret-42"},
        json={"update_id": 1002, "message": {"chat": {"id": "101"}, "from": {"username": "alice"}, "text": "Urgent status check"}},
    )
    assert good_wh.status_code == 200
    assert good_wh.json()["accepted"] is True

    # Sending message requires operator approval
    send_task = centre.submit_command("Send message on Telegram: Nightly backup succeeded", execute=True)
    assert send_task.status == TaskStatus.AWAITING_APPROVAL
    assert len(send_task.approvals) == 1

    decided, done = centre.approve_request(send_task.approvals[0].id, approve=True)
    assert decided.status == ApprovalStatus.APPROVED
    assert done is not None and done.status == TaskStatus.COMPLETED
    centre.close()


def test_whatsapp_interface_honestly_disabled_without_credentials(tmp_path: Path) -> None:
    settings = _settings(tmp_path, messaging_provider="whatsapp")
    centre = PersonalAICommandCentre(settings)
    assert isinstance(centre.messaging_provider, WhatsAppBusinessProvider)
    st = centre.messaging_provider.status()
    assert st["configured"] is False
    assert st["connected"] is False
    centre.close()

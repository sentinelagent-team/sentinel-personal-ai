"""Tests for Email Agent, Mock inbox, OAuth gating, DPAPI vault encryption, and API routes."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.email.providers import GmailOAuthProvider
from personal_ai.schemas.tasks import ApprovalStatus, StepStatus, TaskStatus


def _settings(tmp_path: Path, **extra) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "email_test.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="email-op-token-1234",
        security_mode="mock",
        model_provider="mock",
        **extra,
    )


def test_email_read_summarize_draft_and_gated_send(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    app = create_app(centre)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {settings.operator_token}"}

    # Inbox & search
    inbox = client.get("/api/email/inbox", headers=headers)
    assert inbox.status_code == 200
    assert inbox.json()["count"] >= 2

    search = client.get("/api/email/search?q=professor", headers=headers)
    assert search.status_code == 200
    assert any("professor" in m["sender"].lower() for m in search.json()["messages"])

    # Summarize via Command Centre (read-only, completes without approval)
    sum_task = centre.submit_command("Summarize my email inbox", execute=True)
    assert sum_task.status == TaskStatus.COMPLETED
    assert sum_task.steps[0].output["total_messages"] >= 2

    # Send command drafts locally first, then pauses at email_send approval gate
    send_task = centre.submit_command(
        "Send email to professor@university.example regarding final report", execute=True
    )
    assert send_task.status == TaskStatus.AWAITING_APPROVAL
    assert send_task.steps[0].status == StepStatus.COMPLETED  # email_draft_reply
    assert send_task.steps[1].status == StepStatus.AWAITING_APPROVAL  # email_send
    assert len(send_task.approvals) == 1
    app_id = send_task.approvals[0].id
    assert "draft-" in str(send_task.steps[1].arguments.get("draft_id", ""))

    # Approve send -> completes cleanly and marks draft sent
    decided, final = centre.approve_request(app_id, approve=True)
    assert decided.status == ApprovalStatus.APPROVED
    assert final is not None and final.status == TaskStatus.COMPLETED
    drafts = centre.email_provider.list_drafts()  # type: ignore[attr-defined]
    assert any(d["status"] == "sent" for d in drafts)
    centre.close()


def test_gmail_oauth_encrypts_secrets_and_reports_unauthenticated(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path,
        email_provider="gmail",
        gmail_client_id="gmail-client-123",
        gmail_client_secret="gmail-secret-xyz",
    )
    centre = PersonalAICommandCentre(settings)
    assert isinstance(centre.email_provider, GmailOAuthProvider)
    status = centre.email_provider.status()
    assert status["authenticated"] is False
    assert status["connected"] is False
    url = centre.email_provider.build_authorization_url(state="st-123")
    assert "accounts.google.com/o/oauth2/v2/auth" in url
    assert "gmail-secret-xyz" not in url

    # Secret store encrypts tokens outside SQLite
    centre.secret_store.set_secret("oauth:gmail:default", {"access_token": "tok-secret-999"})
    raw_vault = settings.resolved_vault_path().read_text(encoding="utf-8")
    assert "tok-secret-999" not in raw_vault
    loaded = centre.secret_store.get_secret("oauth:gmail:default")
    assert loaded == {"access_token": "tok-secret-999"}
    centre.close()

"""Phase 2 integration & security tests for background reminder and scheduled-messaging workers."""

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
from threading import Barrier, Lock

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
from personal_ai.integrations.messaging.providers import TelegramBotProvider
from personal_ai.schemas.tasks import ApprovalStatus

SENTINELAGENT_REPO = Path(__file__).resolve().parents[3] / "sentinelagent"
SENTINELAGENT_PYTHON = SENTINELAGENT_REPO / ".venv" / (
    "Scripts/python.exe" if os.name == "nt" else "bin/python"
)
SENTINELAGENT_SCRIPT = SENTINELAGENT_REPO / "scripts" / "run_audited_runtime.py"
SENTINELAGENT_AGENTS_CFG = SENTINELAGENT_REPO / "config" / "personal-ai-agents.example.json"

ALL_RUNTIME_SECRETS = {
    "runtime-command-centre": "p2-cc-secret-0123456789abcdef",
    "runtime-computer-agent": "p2-ca-secret-0123456789abcdef",
    "runtime-email-agent": "p2-em-secret-0123456789abcdef",
    "runtime-messaging-agent": "p2-ms-secret-0123456789abcdef",
    "runtime-daily-agent": "p2-da-secret-0123456789abcdef",
    "runtime-knowledge-agent": "p2-kb-secret-0123456789abcdef",
    "runtime-voice-agent": "p2-vc-secret-0123456789abcdef",
    "runtime-executor": "p2-ex-secret-0123456789abcdef",
}
READER_TOK = "p2-live-reader-token"
ADMIN_TOK = "p2-live-admin-token"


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
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def _wait_until(predicate, *, timeout_sec: float = 4.0, step_sec: float = 0.04) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(step_sec)
    return bool(predicate())


def _base_settings(tmp_path: Path, **extra) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    params = {
        "base_dir": tmp_path,
        "db_path": tmp_path / "phase2.db",
        "secrets_vault_path": tmp_path / "vault.json",
        "allowed_workspaces": (ws,),
        "operator_token": "p2-operator-token-1234",
        "timezone": "Asia/Kolkata",
        "security_mode": "mock",
        "model_provider": "mock",
        "worker_poll_interval_sec": 0.05,
        "worker_retry_base_backoff_sec": 0.05,
        "worker_retry_max_backoff_sec": 0.25,
    }
    params.update(extra)
    return Settings(**params)


def test_1_reminder_fires_automatically_and_3_recurring_preserves_timezone(tmp_path: Path) -> None:
    """Tests 1 & 3: Reminder fires automatically in FastAPI lifespan; recurring spawns next occurrence."""
    settings = _base_settings(tmp_path)
    centre = PersonalAICommandCentre(settings)
    fired_events: list[dict] = []
    centre.background_worker.set_reminder_callback(lambda rem: fired_events.append(rem))
    app = create_app(centre)
    headers = {"Authorization": f"Bearer {settings.operator_token}"}

    due_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    try:
        with TestClient(app) as client:
            health = client.get("/api/workers/health", headers=headers)
            assert health.status_code == 200
            assert health.json()["worker"]["status"] == "running"

            res = client.post(
                "/api/daily/reminders",
                headers=headers,
                json={
                    "title": "Standup ping",
                    "remind_at": due_at,
                    "timezone": "Asia/Kolkata",
                    "recurrence_rule": "daily",
                },
            )
            assert res.status_code == 200
            rem_id = res.json()["reminder"]["id"]

            assert _wait_until(
                lambda: (centre.daily_store.get_reminder(rem_id) or {}).get("status") == "fired"
            )
            # Non-blocking API remains responsive while worker is running
            state_res = client.get("/api/health")
            assert state_res.status_code == 200
            assert state_res.json()["worker_status"] == "running"

            fired = centre.daily_store.get_reminder(rem_id)
            assert fired is not None
            assert fired["status"] == "fired"
            assert fired["fired_at"] is not None
            assert fired["last_trace_id"]
            assert fired["timezone"] == "Asia/Kolkata"

            # Next recurrence is queued in pending status for +1 day and does not fire prematurely
            all_rems = centre.daily_store.list_reminders()
            pending_rems = [r for r in all_rems if r["status"] == "pending"]
            assert len(pending_rems) == 1
            assert pending_rems[0]["timezone"] == "Asia/Kolkata"
            assert pending_rems[0]["recurrence_rule"] == "daily"
            assert len(fired_events) == 1

            audits = centre.audit.list_events(trace_id=fired["last_trace_id"])
            assert any(e.event_type == "REMINDER_FIRED" for e in audits)
    finally:
        centre.close()


def test_2_reminder_does_not_fire_twice_and_8_concurrent_workers(tmp_path: Path) -> None:
    """Tests 2 & 8: Duplicate worker execution / concurrent polling never duplicates reminders or sends."""
    settings = _base_settings(tmp_path, background_workers_enabled=False)
    centre_a = PersonalAICommandCentre(settings)
    centre_b = PersonalAICommandCentre(settings)

    fire_count = 0
    fire_lock = Lock()

    def _on_fire(_rem: dict) -> None:
        nonlocal fire_count
        time.sleep(0.03)
        with fire_lock:
            fire_count += 1

    centre_a.background_worker.set_reminder_callback(_on_fire)
    centre_b.background_worker.set_reminder_callback(_on_fire)

    try:
        past = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
        rem = centre_a.daily_store.create_reminder(title="Single fire check", remind_at=past)

        sched = centre_a.schedule_message(
            conversation_id="tg-chat-101",
            text="Concurrent worker once-only message",
            scheduled_for=(datetime.now(timezone.utc) + timedelta(milliseconds=100)).isoformat(),
        )
        centre_a.approve_request(sched["approval"].id, approve=True, resume=False)
        time.sleep(0.15)

        barrier = Barrier(2)

        def _run_worker(c: PersonalAICommandCentre) -> dict:
            barrier.wait()
            return c.background_worker.run_once()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_run_worker, centre_a)
            f2 = pool.submit(_run_worker, centre_b)
            r1 = f1.result(timeout=5)
            r2 = f2.result(timeout=5)

        assert fire_count == 1
        assert (centre_a.daily_store.get_reminder(rem["id"]) or {})["status"] == "fired"
        assert (r1["reminders_fired"] + r2["reminders_fired"]) == 1
        assert (r1["scheduled_messages"]["sent"] + r2["scheduled_messages"]["sent"]) == 1

        outbound = [
            m
            for m in centre_a.messaging_provider.read_messages("tg-chat-101")
            if m["body_text"] == "Concurrent worker once-only message"
        ]
        assert len(outbound) == 1
        assert outbound[0]["status"] == "sent"
    finally:
        centre_b.close()
        centre_a.close()


def test_4_scheduled_message_sends_when_due_and_5_unapproved_never_sent(tmp_path: Path) -> None:
    """Tests 4 & 5 over live SentinelAgent HTTP: Approved due message sends; unapproved/tampered never send."""
    priv_b64, pub_keys = _ephemeral_operator_keypair()
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel_state", port, pub_keys)
    settings = _base_settings(
        tmp_path,
        security_mode="http",
        sentinel_base_url=base_url,
        sentinel_api_token=READER_TOK,
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
        operator_private_key_b64=priv_b64,
        worker_poll_interval_sec=0.05,
    )
    centre = PersonalAICommandCentre(settings)
    app = create_app(centre)
    headers = {"Authorization": f"Bearer {settings.operator_token}"}

    try:
        # 5a. Unapproved message past due MUST NEVER send
        unapproved = centre.schedule_message(
            conversation_id="tg-chat-101",
            text="NEVER SEND WITHOUT APPROVAL",
            scheduled_for=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
        )
        # 5b. Tampered-status-without-approval in SQLite MUST STILL NEVER send
        tampered_status = centre.schedule_message(
            conversation_id="tg-chat-101",
            text="TAMPERED DIRECT SQLITE STATUS",
            scheduled_for=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
        )
        with centre.store.lock, centre.store.connection:
            centre.store.connection.execute(
                "UPDATE scheduled_messages SET status = 'scheduled' WHERE id = ?",
                (tampered_status["job"]["id"],),
            )

        # 4. Scheduled message due in 0.4s: approved before due -> waits until due -> sends via SentinelAgent HTTP
        due_soon = (datetime.now(timezone.utc) + timedelta(milliseconds=400)).isoformat()
        with TestClient(app) as client:
            created = client.post(
                "/api/messaging/scheduled",
                headers=headers,
                json={
                    "conversation_id": "tg-chat-101",
                    "text": "Live SentinelAgent scheduled send",
                    "scheduled_for": due_soon,
                    "timezone": "Asia/Kolkata",
                },
            )
            assert created.status_code == 200
            job_id = created.json()["job"]["id"]
            apr_id = created.json()["approval"]["id"]

            # Approve BEFORE due time -> job moves to 'scheduled', zero messages sent yet
            dec = client.post(
                f"/api/approvals/{apr_id}/decide",
                headers=headers,
                json={"approve": True},
            )
            assert dec.status_code == 200
            assert dec.json()["approval"]["status"] == ApprovalStatus.APPROVED.value
            early_msgs = centre.messaging_provider.read_messages("tg-chat-101")
            assert not any(m["body_text"] == "Live SentinelAgent scheduled send" for m in early_msgs)

            # Wait until background worker dispatches it when due
            assert _wait_until(
                lambda: (centre.scheduled_messaging.get_job(job_id) or {}).get("status") == "sent",
                timeout_sec=5.0,
            )

            # Verify unapproved never sent and tampered status transitioned to approval_required
            assert (
                centre.scheduled_messaging.get_job(unapproved["job"]["id"]) or {}
            ).get("status") == "pending_approval"
            tampered_after = centre.scheduled_messaging.get_job(tampered_status["job"]["id"])
            assert tampered_after is not None
            assert tampered_after["status"] == "approval_required"

            all_msgs = centre.messaging_provider.read_messages("tg-chat-101")
            assert not any("NEVER SEND" in m["body_text"] for m in all_msgs)
            assert not any("TAMPERED DIRECT" in m["body_text"] for m in all_msgs)
            sent_live = [m for m in all_msgs if m["body_text"] == "Live SentinelAgent scheduled send"]
            assert len(sent_live) == 1

            # Verify SentinelAgent audit trail recorded authorization + grant redemption + outcome with matching trace_id
            job_rec = centre.scheduled_messaging.get_job(job_id)
            assert job_rec is not None
            r_audit = httpx.get(
                f"{base_url}/api/audit",
                headers={"Authorization": f"Bearer {READER_TOK}"},
                timeout=2.0,
            )
            assert r_audit.status_code == 200
            events = [
                e for e in r_audit.json().get("audit_trail", []) if e.get("trace_id") == job_rec["trace_id"]
            ]
            event_types = {e.get("event_type") for e in events}
            assert "EXTERNAL_ACTION_AUTHORIZATION" in event_types
            assert "EXTERNAL_GRANT_REDEMPTION" in event_types
            assert "EXTERNAL_ACTION_OUTCOME" in event_types
    finally:
        centre.close()
        _stop_proc(proc)


def test_6_expired_approval_and_modified_content_require_renewed_authorization(tmp_path: Path) -> None:
    """Test 6 over live SentinelAgent HTTP: Expired approval & modified payload require fresh operator approval."""
    priv_b64, pub_keys = _ephemeral_operator_keypair()
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel_state", port, pub_keys)
    settings = _base_settings(
        tmp_path,
        security_mode="http",
        sentinel_base_url=base_url,
        sentinel_api_token=READER_TOK,
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
        operator_private_key_b64=priv_b64,
        background_workers_enabled=False,
    )
    centre = PersonalAICommandCentre(settings)
    try:
        # 6a. Approve with 0.5s TTL while scheduled_for is 0.9s later -> expires before due!
        sched_res = centre.schedule_message(
            conversation_id="tg-chat-101",
            text="Renew me after expiry",
            scheduled_for=(datetime.now(timezone.utc) + timedelta(seconds=0.9)).isoformat(),
            approval_ttl_seconds=0.5,
        )
        job_id = sched_res["job"]["id"]
        old_apr_id = sched_res["approval"].id

        decided, _ = centre.approve_request(old_apr_id, approve=True, resume=False)
        assert decided.status == ApprovalStatus.APPROVED

        # Wait past BOTH expiry and scheduled_for
        time.sleep(1.1)
        tick = centre.background_worker.run_once()
        assert tick["scheduled_messages"]["sent"] == 0
        assert tick["scheduled_messages"]["reauth_required"] == 1

        job_after = centre.scheduled_messaging.get_job(job_id)
        assert job_after is not None
        assert job_after["status"] == "approval_required"
        assert job_after["last_error"] == "approval_expired"
        new_apr_id = job_after["approval_id"]
        assert new_apr_id != old_apr_id
        assert not any(
            m["body_text"] == "Renew me after expiry"
            for m in centre.messaging_provider.read_messages("tg-chat-101")
        )

        # Operator approves the renewed ApprovalRequest -> now sends cleanly through live SentinelAgent!
        decided2, _ = centre.approve_request(new_apr_id, approve=True, resume=True)
        assert decided2.status == ApprovalStatus.APPROVED
        job_final = centre.scheduled_messaging.get_job(job_id)
        assert job_final is not None and job_final["status"] == "sent"
        assert len([
            m
            for m in centre.messaging_provider.read_messages("tg-chat-101")
            if m["body_text"] == "Renew me after expiry"
        ]) == 1

        # 6b. Modifying scheduled content/recipient after approval invalidates & requires renewed auth
        mod_res = centre.schedule_message(
            conversation_id="tg-chat-101",
            text="Original scheduled body",
            scheduled_for=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
        )
        centre.approve_request(mod_res["approval"].id, approve=True, resume=False)
        with centre.store.lock, centre.store.connection:
            centre.store.connection.execute(
                "UPDATE scheduled_messages SET body_text = ? WHERE id = ?",
                ("Tampered modified body", mod_res["job"]["id"]),
            )
        tick2 = centre.background_worker.run_once()
        assert tick2["scheduled_messages"]["reauth_required"] == 1
        assert tick2["scheduled_messages"]["sent"] == 0
        mod_after = centre.scheduled_messaging.get_job(mod_res["job"]["id"])
        assert mod_after is not None
        assert mod_after["status"] == "approval_required"
        assert mod_after["last_error"] == "approval_payload_mismatch"
        assert not any(
            "Tampered modified body" in m["body_text"] or "Original scheduled body" in m["body_text"]
            for m in centre.messaging_provider.read_messages("tg-chat-101")
        )
    finally:
        centre.close()
        _stop_proc(proc)


def test_7_application_restart_recovers_pending_and_stale_processing_jobs(tmp_path: Path) -> None:
    """Test 7: Restart recovers pending jobs and stale abandoned 'processing' claims safely."""
    settings = _base_settings(tmp_path, background_workers_enabled=True, worker_poll_interval_sec=0.05)
    centre1 = PersonalAICommandCentre(settings)
    try:
        # Pending reminder + approved scheduled job created before crash/restart
        rem_stale = centre1.daily_store.create_reminder(
            title="Crashed worker reminder",
            remind_at=(datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat(),
        )
        msg_res = centre1.schedule_message(
            conversation_id="tg-chat-101",
            text="Recovered after restart",
            scheduled_for=(datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat(),
        )
        centre1.approve_request(msg_res["approval"].id, approve=True, resume=False)

        # Simulate mid-flight crash by leaving both in 'processing' with expired worker lease
        expired_lease = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
        with centre1.store.lock, centre1.store.connection:
            centre1.store.connection.execute(
                """
                UPDATE daily_reminders
                SET status = 'processing', claimed_by = 'dead-worker',
                    claimed_at_utc = ?, claim_expires_at_utc = ?, attempt_count = 1
                WHERE id = ?
                """,
                (expired_lease, expired_lease, rem_stale["id"]),
            )
            centre1.store.connection.execute(
                """
                UPDATE scheduled_messages
                SET status = 'processing', claimed_by = 'dead-worker',
                    claimed_at_utc = ?, claim_expires_at_utc = ?, attempt_count = 1
                WHERE id = ?
                """,
                (expired_lease, expired_lease, msg_res["job"]["id"]),
            )
    finally:
        centre1.close()

    # Restart process against the same SQLite DB
    centre2 = PersonalAICommandCentre(settings)
    try:
        with TestClient(create_app(centre2)):
            assert _wait_until(
                lambda: (
                    (centre2.daily_store.get_reminder(rem_stale["id"]) or {}).get("status") == "fired"
                    and (centre2.scheduled_messaging.get_job(msg_res["job"]["id"]) or {}).get("status")
                    == "sent"
                ),
                timeout_sec=4.0,
            )
        rems = centre2.daily_store.get_reminder(rem_stale["id"])
        assert rems is not None and rems["status"] == "fired"
        job = centre2.scheduled_messaging.get_job(msg_res["job"]["id"])
        assert job is not None and job["status"] == "sent"
        assert centre2.background_worker.status()["counters"]["recovered_claims_total"] >= 2
    finally:
        centre2.close()


def test_9_provider_failures_rate_limits_retry_after_and_reminder_backoff(tmp_path: Path) -> None:
    """Test 9: Handles HTTP 429 Retry-After, 503 transient errors, reminder failure backoff, and permanent errors."""
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "0.15"},
                json={"ok": False, "parameters": {"retry_after": 0.15}},
            )
        if attempts == 2:
            return httpx.Response(503, json={"ok": False, "description": "temporarily unavailable"})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 777}})

    settings = _base_settings(
        tmp_path,
        background_workers_enabled=False,
        telegram_bot_token="123456:fake-test-token",
        worker_retry_base_backoff_sec=0.05,
        worker_retry_max_backoff_sec=0.2,
    )
    centre = PersonalAICommandCentre(settings)
    tg_provider = TelegramBotProvider(settings, centre.store, transport=httpx.MockTransport(handler))
    centre.messaging_provider = tg_provider
    centre.scheduled_messaging._messaging_agent.provider = tg_provider  # noqa: SLF001

    try:
        # Scheduled message hits 429 (retry-after=0.15s), then 503, then 200 ok
        sched = centre.schedule_message(
            conversation_id="tg-chat-101",
            text="Telegram backoff test",
            scheduled_for=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
            max_attempts=4,
        )
        centre.approve_request(sched["approval"].id, approve=True, resume=False)

        t1 = centre.background_worker.run_once()
        assert t1["scheduled_messages"]["retried"] == 1
        job1 = centre.scheduled_messaging.get_job(sched["job"]["id"])
        assert job1 is not None and job1["status"] == "retry_wait"
        assert job1["retry_after_seconds"] == pytest.approx(0.15)

        # Immediate poll before retry_after elapses must NOT hit provider early
        t_early = centre.background_worker.run_once()
        assert t_early["scheduled_messages"]["claimed"] == 0
        assert attempts == 1

        time.sleep(0.18)
        t2 = centre.background_worker.run_once()
        assert t2["scheduled_messages"]["retried"] == 1
        assert attempts == 2

        time.sleep(0.15)
        t3 = centre.background_worker.run_once()
        assert t3["scheduled_messages"]["sent"] == 1
        assert attempts == 3
        job_done = centre.scheduled_messaging.get_job(sched["job"]["id"])
        assert job_done is not None
        assert job_done["status"] == "sent"
        assert job_done["external_message_id"] == "777"

        # Reminder transient failures respect max_attempts & mark 'failed' once exhausted
        rem = centre.daily_store.create_reminder(
            title="Failing reminder hook",
            remind_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
            max_attempts=2,
        )
        centre.background_worker.set_reminder_callback(
            lambda _r: (_ for _ in ()).throw(RuntimeError("notifier offline"))
        )
        centre.background_worker.run_once()
        rem1 = centre.daily_store.get_reminder(rem["id"])
        assert rem1 is not None and rem1["status"] == "retry_wait"
        assert "RuntimeError: notifier offline" in (rem1["last_error"] or "")

        time.sleep(0.1)
        centre.background_worker.run_once()
        rem2 = centre.daily_store.get_reminder(rem["id"])
        assert rem2 is not None and rem2["status"] == "failed"
        assert rem2["attempt_count"] == 2
    finally:
        tg_provider.close()
        centre.close()


def test_10_graceful_shutdown_does_not_corrupt_job_state(tmp_path: Path) -> None:
    """Test 10: Shutting down FastAPI lifespan mid-tick drains cleanly without corrupting SQLite state."""
    settings = _base_settings(tmp_path, worker_poll_interval_sec=0.05)
    centre = PersonalAICommandCentre(settings)
    started_event_seen = False

    def _slow_hook(_rem: dict) -> None:
        nonlocal started_event_seen
        started_event_seen = True
        time.sleep(0.12)

    centre.background_worker.set_reminder_callback(_slow_hook)
    rem = centre.daily_store.create_reminder(
        title="Graceful drain reminder",
        remind_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
    )
    app = create_app(centre)
    try:
        with TestClient(app):
            assert _wait_until(lambda: started_event_seen, timeout_sec=2.0)
        # Exiting TestClient stops worker gracefully and awaits in-flight tick completion
        st = centre.background_worker.status()
        assert st["status"] == "stopped"
        assert st["live_task_active"] is False
        rem_after = centre.daily_store.get_reminder(rem["id"])
        assert rem_after is not None and rem_after["status"] == "fired"
    finally:
        centre.close()


def test_11_sentinelagent_outage_fails_closed_for_scheduled_messages(tmp_path: Path) -> None:
    """Test 11: SentinelAgent outage fails closed on scheduled message dispatch, then recovers when back online."""
    priv_b64, pub_keys = _ephemeral_operator_keypair()
    port = _free_port()
    proc, base_url = _spawn_sentinel(tmp_path / "sentinel_state", port, pub_keys)
    settings = _base_settings(
        tmp_path,
        security_mode="http",
        sentinel_base_url=base_url,
        sentinel_api_token=READER_TOK,
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
        operator_private_key_b64=priv_b64,
        background_workers_enabled=False,
        worker_retry_base_backoff_sec=0.05,
        worker_retry_max_backoff_sec=0.2,
    )
    centre = PersonalAICommandCentre(settings)
    proc2 = None
    try:
        sched = centre.schedule_message(
            conversation_id="tg-chat-101",
            text="Do not send during outage",
            scheduled_for=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
            max_attempts=3,
        )
        centre.approve_request(sched["approval"].id, approve=True, resume=False)

        # Bring SentinelAgent down BEFORE dispatch
        _stop_proc(proc)
        tick = centre.background_worker.run_once()
        assert tick["scheduled_messages"]["sent"] == 0
        assert tick["scheduled_messages"]["retried"] == 1

        job_outage = centre.scheduled_messaging.get_job(sched["job"]["id"])
        assert job_outage is not None
        assert job_outage["status"] == "retry_wait"
        assert "unavailable" in (job_outage["last_error"] or "").lower()
        assert not any(
            m["body_text"] == "Do not send during outage"
            for m in centre.messaging_provider.read_messages("tg-chat-101")
        )

        # Bring SentinelAgent back online on the same port/state_dir -> retry succeeds!
        time.sleep(0.1)
        proc2, _ = _spawn_sentinel(tmp_path / "sentinel_state", port, pub_keys)
        tick_recovered = centre.background_worker.run_once()
        assert tick_recovered["scheduled_messages"]["sent"] == 1
        job_final = centre.scheduled_messaging.get_job(sched["job"]["id"])
        assert job_final is not None and job_final["status"] == "sent"
        assert len([
            m
            for m in centre.messaging_provider.read_messages("tg-chat-101")
            if m["body_text"] == "Do not send during outage"
        ]) == 1
    finally:
        centre.close()
        _stop_proc(proc)
        if proc2 is not None:
            _stop_proc(proc2)

"""Phase 5 database, backup/recovery, concurrency, key rotation, and workspace hardening tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import shutil
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient
from tests.integration.test_phase4_dashboard import (
    ALL_RUNTIME_SECRETS,
    READER_TOK,
    _free_port,
    _spawn_sentinel,
    _stop_proc,
)

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.integrations.computer.executor import (
    WindowsWorkspaceExecutor,
    WorkspaceBoundaryError,
    validate_workspace_path,
)
from personal_ai.integrations.daily.scheduler import DailyAssistantStore
from personal_ai.schemas.security import (
    ExecutionGrant,
    GrantRedeemResult,
    build_step_digest_payload,
    compute_canonical_digest,
)
from personal_ai.schemas.tasks import TaskStatus
from personal_ai.security.operator_signing import load_or_create_operator_signer
from personal_ai.security.redaction import REDACTED, SecretRedactingFilter, redact_text
from personal_ai.security.secret_store import ProtectedSecretStore


def _gen_keypair() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    return priv_b64, pub_b64


def _base_settings(tmp_path: Path, **extra) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    params = {
        "base_dir": tmp_path,
        "db_path": tmp_path / "p5.db",
        "secrets_vault_path": tmp_path / "vault.json",
        "allowed_workspaces": (ws,),
        "operator_token": "p5-op-token-123456",
        "operator_token_ephemeral": False,
        "session_secret": "p5-session-secret-123456",
        "security_mode": "mock",
        "model_provider": "mock",
        "background_workers_enabled": False,
    }
    params.update(extra)
    return Settings(**params)


def test_migration_idempotency_and_interrupted_migration_recovery(tmp_path: Path) -> None:
    """Recover cleanly if a previous startup crashed mid-migration 006 before schema_migrations write."""
    db_path = tmp_path / "interrupted.db"
    store1 = SQLiteStore(db_path)
    migrations = store1.applied_migrations()
    assert len(migrations) == 8
    assert migrations[-1] == "008_telegram_mobile_command_centre"
    store1.close()

    # Simulate partial interruption of 006/007 by removing their schema_migrations rows
    # while leaving the altered columns already in place on daily_reminders & scheduled_messages
    raw_conn = sqlite3.connect(str(db_path))
    with raw_conn:
        raw_conn.execute(
            "DELETE FROM schema_migrations WHERE version IN ('006_background_scheduling', '007_scheduled_message_retry_grant')"
        )
    raw_conn.close()

    # Re-opening store must detect pre-existing columns, complete cleanly, and remain idempotent
    store2 = SQLiteStore(db_path)
    diag = store2.integrity_check()
    assert diag["ok"] is True
    assert diag["journal_mode"].lower() == "wal"
    assert len(diag["migrations_applied"]) == 8
    store2.close()

    # Third open against existing DB stays identical
    store3 = SQLiteStore(db_path)
    assert store3.applied_migrations() == diag["migrations_applied"]
    store3.close()


def test_consistent_backup_tamper_detection_and_restore_preserves_audit_and_receipts(
    tmp_path: Path,
) -> None:
    """Create consistent WAL backup, reject corrupt/tampered backups, and restore intact state."""
    db_path = tmp_path / "primary.db"
    settings = _base_settings(tmp_path, db_path=db_path)
    centre = PersonalAICommandCentre(settings)
    try:
        ws = settings.resolved_workspaces()[0]
        task = centre.submit_command("Create a folder named BackupDemo", execute=True)
        assert task.status == TaskStatus.AWAITING_APPROVAL
        _, completed = centre.approve_request(task.approvals[0].id, approve=True)
        assert completed is not None and completed.status == TaskStatus.COMPLETED
        assert (ws / "BackupDemo").is_dir()

        backup_file = tmp_path / "backups" / "snapshot.db"
        binfo = centre.store.create_backup(backup_file)
        assert binfo["row_counts"]["tasks"] >= 1
        assert binfo["row_counts"]["audit_events"] >= 2
        assert binfo["row_counts"]["execution_receipts"] >= 1
        verified = SQLiteStore.verify_backup(backup_file)
        assert verified["valid"] is True

        # Tamper with backup manifest -> must fail closed and NOT overwrite target
        tamper_copy = tmp_path / "backups" / "tampered.db"
        shutil.copy2(backup_file, tamper_copy)
        manifest_copy = tmp_path / "backups" / "tampered.db.manifest.json"
        manifest_data = json.loads((tmp_path / "backups" / "snapshot.db.manifest.json").read_text(encoding="utf-8"))
        manifest_data["sha256"] = "0" * 64
        manifest_copy.write_text(json.dumps(manifest_data), encoding="utf-8")
        with pytest.raises(ValueError, match="SHA-256"):
            SQLiteStore.restore_from_backup(tamper_copy, tmp_path / "unused_target.db")

        # Empty/truncated backup -> must fail closed
        empty_bak = tmp_path / "backups" / "empty.db"
        empty_bak.write_bytes(b"")
        with pytest.raises(ValueError, match="empty"):
            SQLiteStore.restore_from_backup(empty_bak, tmp_path / "unused_target2.db")
    finally:
        centre.close()

    # Corrupt primary DB intentionally, verify pre-restore copy is kept & backup restores intact rows
    db_path.write_bytes(b"CORRUPTED_SQLITE_BYTES")
    restore_res = SQLiteStore.restore_from_backup(tmp_path / "backups" / "snapshot.db", db_path)
    assert restore_res["restored"] is True
    assert restore_res["pre_restore_backup"] is not None

    restored_store = SQLiteStore(db_path)
    try:
        ic = restored_store.integrity_check()
        assert ic["ok"] is True
        assert ic["row_counts"]["tasks"] >= 1
        assert ic["row_counts"]["audit_events"] >= 2
        assert ic["row_counts"]["execution_receipts"] >= 1
        assert len(restored_store.list_tasks()) >= 1
    finally:
        restored_store.close()


def test_concurrent_sqlite_writes_and_multi_worker_atomic_reminder_claims(tmp_path: Path) -> None:
    """Concurrent DB writes and racing pollers never drop writes or double-fire reminders."""
    db_path = tmp_path / "concurrency.db"
    store = SQLiteStore(db_path)
    daily = DailyAssistantStore(store, default_timezone="UTC")
    fired_ids: list[str] = []

    try:
        past_due = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        created_rems = [
            daily.create_reminder(title=f"Rem {i}", remind_at=past_due, tz_name="UTC")
            for i in range(6)
        ]

        # 1. Concurrent audit + receipt + daily reads/writes across 8 threads
        def db_worker(idx: int) -> None:
            store.save_receipt(
                idempotency_key=f"idem-{idx}",
                task_id=f"task-{idx}",
                step_id=f"step-{idx}",
                tool_name="write_file",
                canonical_digest=f"{idx:064x}",
                grant_id=f"grant-{idx}",
                status="completed",
                receipt={"index": idx},
            )
            _ = store.get_receipt(f"idem-{idx}")

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(db_worker, range(24)))

        assert store.integrity_check()["row_counts"]["execution_receipts"] == 24

        # 2. 4 racing pollers sharing SQLite must claim & fire each reminder strictly once
        def poll_worker(worker_num: int) -> list[dict]:
            return daily.poll_due_reminders(
                worker_id=f"racer-{worker_num}",
                on_fire=lambda r: fired_ids.append(r["id"]),
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(poll_worker, range(4)))

        total_fired = sum(len(r) for r in results)
        assert total_fired == len(created_rems) == 6
        assert len(fired_ids) == 6
        assert len(set(fired_ids)) == 6
    finally:
        store.close()


def test_graceful_shutdown_worker_recovery_and_health_state_classification(tmp_path: Path) -> None:
    """Health endpoint classifies healthy, degraded, unavailable, and failed cleanly across lifecycle."""
    settings = _base_settings(
        tmp_path,
        background_workers_enabled=True,
        worker_poll_interval_sec=0.1,
    )
    centre = PersonalAICommandCentre(settings)
    app = create_app(centre)

    # Inject an expired stale processing claim BEFORE startup to verify startup recovery
    past_due = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    rem = centre.daily_store.create_reminder(title="Stale Worker Recovery", remind_at=past_due, tz_name="UTC")
    with centre.store.lock, centre.store.connection:
        centre.store.connection.execute(
            """
            UPDATE daily_reminders
            SET status = 'processing',
                claimed_by = 'crashed-worker',
                claim_expires_at_utc = ?,
                attempt_count = 1
            WHERE id = ?
            """,
            (past_due, rem["id"]),
        )

    try:
        with TestClient(app) as client:
            # Wait briefly for worker loop tick & stale claim recovery -> firing
            deadline = time.time() + 5.0
            while time.time() < deadline:
                cur = centre.daily_store.get_reminder(rem["id"])
                if cur and cur["status"] == "fired":
                    break
                time.sleep(0.05)
            final_rem = centre.daily_store.get_reminder(rem["id"])
            assert final_rem is not None and final_rem["status"] == "fired"

            h_healthy = client.get("/api/health")
            assert h_healthy.status_code == 200
            assert h_healthy.json()["status"] == "healthy"
            assert h_healthy.json()["worker_status"] == "running"

            # Pending outcome marks health degraded (still 200)
            centre.store.save_pending_outcome(
                event_id="po-1",
                task_id="t-1",
                step_id="s-1",
                trace_id="tr-1",
                payload_json="{}",
                last_error="transient",
            )
            h_degraded = client.get("/api/health")
            assert h_degraded.status_code == 200
            assert h_degraded.json()["status"] == "degraded"
            centre.store.delete_pending_outcome("po-1")

        # After lifespan exit, worker stopped cleanly
        assert centre.background_worker.status()["status"] == "stopped"

        # After centre.close(), database is closed -> health classifies as 'failed' (503)
        centre.close()
        client_closed = TestClient(app)
        h_failed = client_closed.get("/api/health")
        assert h_failed.status_code == 503
        assert h_failed.json()["status"] == "failed"
    finally:
        try:
            centre.close()
        except Exception:
            pass

    # Unavailable: HTTP security mode pointing at dead SentinelAgent port -> 503 'unavailable'
    dead_port = _free_port()
    unavail_settings = _base_settings(
        tmp_path,
        db_path=tmp_path / "unavail.db",
        security_mode="http",
        sentinel_base_url=f"http://127.0.0.1:{dead_port}",
        sentinel_api_token="tok-dead",
        sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
    )
    unavail_centre = PersonalAICommandCentre(unavail_settings)
    try:
        unavail_app = create_app(unavail_centre)
        res_unavail = TestClient(unavail_app).get("/api/health")
        assert res_unavail.status_code == 503
        assert res_unavail.json()["status"] == "unavailable"
    finally:
        unavail_centre.close()


def test_secret_store_aesgcm_redaction_and_production_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault uses authenticated encryption + atomic writes; redactor masks tokens; prod fails closed."""
    vault_path = tmp_path / "secrets.vault.json"
    store = ProtectedSecretStore(vault_path, session_secret="vault-session-secret-0123456789")

    # Verify AESGCM path (bypass DPAPI check cleanly by testing _seal(prefer_dpapi=False))
    long_payload = {"access_token": "tok-" + ("A" * 120), "refresh_token": "ref-" + ("B" * 120)}
    sealed_gcm = store._seal(json.dumps(long_payload).encode("utf-8"), prefer_dpapi=False)
    assert sealed_gcm.startswith("aesgcm:")
    assert json.loads(store._unseal(sealed_gcm).decode("utf-8")) == long_payload

    # Tampered AES-GCM tag rejected
    tampered_bytes = bytearray(base64.b64decode(sealed_gcm[7:]))
    tampered_bytes[-1] ^= 0xFF
    with pytest.raises(ValueError, match="integrity"):
        store._unseal("aesgcm:" + base64.b64encode(bytes(tampered_bytes)).decode("ascii"))

    # Legacy hmac: blob still decodes backward-compatibly
    raw_legacy = b'{"legacy": true}'
    nonce = os.urandom(16)
    stream = hashlib.sha256(store._key + nonce).digest()
    xored = bytes(b ^ stream[i % len(stream)] for i, b in enumerate(raw_legacy))
    tag = hmac.new(store._key, nonce + xored, hashlib.sha256).digest()
    legacy_tok = "hmac:" + base64.b64encode(nonce + tag + xored).decode("ascii")
    assert json.loads(store._unseal(legacy_tok).decode("utf-8")) == {"legacy": True}

    store.set_secret("oauth:gmail:default", long_payload)
    assert store.get_secret("oauth:gmail:default") == long_payload

    # Redactor masks Telegram tokens, PEM blocks, query tokens, and logs cleanly
    sample = (
        "Failed calling https://api.telegram.org/bot123456789:AAFakeTelegramSecretABCDEF12345 "
        "with ?access_token=ya29.supersecret and "
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9\n-----END PRIVATE KEY-----"
    )
    cleaned = redact_text(sample)
    assert "AAFakeTelegramSecretABCDEF12345" not in cleaned
    assert "ya29.supersecret" not in cleaned
    assert "MIIEvQIBADANBgkqhkiG9" not in cleaned
    assert REDACTED in cleaned

    logger = logging.getLogger("personal_ai.test_redaction")
    red_filter = SecretRedactingFilter(["explicit-secret-xyz"])
    logger.addFilter(red_filter)
    with caplog.at_level(logging.INFO, logger="personal_ai.test_redaction"):
        logger.info("Leaky log %s", "explicit-secret-xyz")
    assert "explicit-secret-xyz" not in caplog.text

    # Production fail-closed checks
    monkeypatch.setenv("PERSONAL_AI_ENVIRONMENT", "production")
    monkeypatch.delenv("PERSONAL_AI_OPERATOR_TOKEN", raising=False)
    monkeypatch.delenv("PERSONAL_AI_SESSION_SECRET", raising=False)
    with pytest.raises(ValueError, match="OPERATOR_TOKEN"):
        Settings.from_env(base_dir=tmp_path)

    monkeypatch.setenv("PERSONAL_AI_OPERATOR_TOKEN", "prod-op-tok-123456")
    with pytest.raises(ValueError, match="SESSION_SECRET"):
        Settings.from_env(base_dir=tmp_path)

    monkeypatch.setenv("PERSONAL_AI_SESSION_SECRET", "prod-session-secret-123456")
    monkeypatch.setenv("PERSONAL_AI_SECURITY_MODE", "mock")
    with pytest.raises(ValueError, match="http"):
        Settings.from_env(base_dir=tmp_path)

    # Missing Ed25519 private key in production fails closed
    prod_settings = Settings(
        base_dir=tmp_path,
        environment="production",
        security_mode="http",
        operator_token="prod-op-tok-123456",
        session_secret="prod-session-secret-123456",
        operator_signing_key_path=tmp_path / "nonexistent.key",
    )
    with pytest.raises(RuntimeError, match="Ed25519"):
        load_or_create_operator_signer(prod_settings)


def test_operator_key_rotation_preserves_active_approvals_against_live_sentinelagent(
    tmp_path: Path,
) -> None:
    """Rotating Personal AI from key-1 to key-2 preserves pre-approved key-1 execution & accepts key-2."""
    sentinelagent_py = Path(__file__).resolve().parents[3] / "sentinelagent" / ".venv" / (
        "Scripts/python.exe" if os.name == "nt" else "bin/python"
    )
    if not sentinelagent_py.exists():
        pytest.skip("SentinelAgent venv not available")

    priv1, pub1 = _gen_keypair()
    priv2, pub2 = _gen_keypair()
    port = _free_port()
    proc, base_url = _spawn_sentinel(
        tmp_path / "sa_rot_state",
        port,
        {"operator-key-1": pub1, "operator-key-2": pub2},
    )
    db_path = tmp_path / "rot.db"

    try:
        # Phase A: Key-1 signs Approval 1 before restart (simulating pending dispatch / pre-approved step)
        s1 = _base_settings(
            tmp_path,
            db_path=db_path,
            security_mode="http",
            sentinel_base_url=base_url,
            sentinel_api_token=READER_TOK,
            sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
            operator_key_id="operator-key-1",
            operator_private_key_b64=priv1,
        )
        c1 = PersonalAICommandCentre(s1)
        t1 = c1.submit_command("Create a folder named BeforeRotation", execute=True)
        assert t1.status == TaskStatus.AWAITING_APPROVAL
        # Approve without executing yet (`resume=False`), keeping key-1 signed proof in DB
        a1, _ = c1.approve_request(t1.approvals[0].id, approve=True, resume=False)
        assert a1.approval_proof is not None and a1.approval_proof["key_id"] == "operator-key-1"

        # Confirm private key is NEVER written anywhere inside SQLite DB
        c1.close()
        raw_db_text = db_path.read_bytes()
        assert priv1.encode("ascii") not in raw_db_text

        # Phase B: Rotate Personal AI to Key-2 on restart
        s2 = _base_settings(
            tmp_path,
            db_path=db_path,
            security_mode="http",
            sentinel_base_url=base_url,
            sentinel_api_token=READER_TOK,
            sentinel_runtime_secrets=ALL_RUNTIME_SECRETS,
            operator_key_id="operator-key-2",
            operator_private_key_b64=priv2,
        )
        c2 = PersonalAICommandCentre(s2)
        try:
            # 1) Pre-approved Key-1 task STILL resumes & authorizes cleanly via SentinelAgent!
            resumed1 = c2.resume_task(t1.id)
            assert resumed1.status == TaskStatus.COMPLETED
            assert (s2.resolved_workspaces()[0] / "BeforeRotation").is_dir()

            # 2) New task after rotation signs with Key-2 & authorizes cleanly!
            t2 = c2.submit_command("Create a folder named AfterRotation", execute=True)
            assert t2.status == TaskStatus.AWAITING_APPROVAL
            a2, done2 = c2.approve_request(t2.approvals[0].id, approve=True, resume=True)
            assert a2.approval_proof is not None and a2.approval_proof["key_id"] == "operator-key-2"
            assert done2 is not None and done2.status == TaskStatus.COMPLETED
            assert (s2.resolved_workspaces()[0] / "AfterRotation").is_dir()
        finally:
            c2.close()
            raw_db_text_2 = db_path.read_bytes()
            assert priv2.encode("ascii") not in raw_db_text_2
    finally:
        _stop_proc(proc)


def test_workspace_boundaries_nested_links_and_powershell_tree_timeout(tmp_path: Path) -> None:
    """Enforce path traversal, ADS, nested link rejection in copy_path, env scrub, and PS tree-kill."""
    ws = (tmp_path / "workspaces").resolve()
    outside = (tmp_path / "outside").resolve()
    ws.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP_SECRET_VALUE", encoding="utf-8")

    # Traversal, UNC, ADS, drive-relative blocked
    for bad_path in (
        "../outside/secret.txt",
        r"\\localhost\c$\Windows\win.ini",
        "note.txt:hidden_stream",
        "C:relative.txt",
        str(outside / "secret.txt"),
    ):
        with pytest.raises(WorkspaceBoundaryError):
            validate_workspace_path(bad_path, (ws,))

    # Symlink / junction check inside copy_path directory tree (if OS allows symlinks, else mock reparse flag check)
    src_dir = ws / "proj"
    src_dir.mkdir()
    (src_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")
    escape_link = src_dir / "nested_escape"
    link_created = False
    try:
        os.symlink(str(outside), str(escape_link), target_is_directory=True)
        link_created = True
    except (OSError, NotImplementedError):
        pass

    executor = WindowsWorkspaceExecutor(allowed_workspaces=(ws,), allowed_apps=("notepad",))

    def _allow_redeem(grant: ExecutionGrant, digest: str, **_kw) -> GrantRedeemResult:
        return GrantRedeemResult(redeemed=True, reason="ok", grant_id=grant.grant_id)

    def _make_grant(tool_name: str, operation: str, args: dict) -> ExecutionGrant:
        payload = build_step_digest_payload(
            tool_name=tool_name,
            operation=operation,
            target_resource="workspace",
            arguments=args,
            workspace=str(ws),
            destination=str(ws / "copied_proj") if tool_name == "copy_path" else None,
            source_workspace=str(ws) if tool_name == "copy_path" else None,
            source_resolved=str(src_dir) if tool_name == "copy_path" else None,
        )
        return ExecutionGrant(
            grant_id="grant-p5",
            intent_id="intent-p5",
            task_id="task-p5",
            trace_id="trace-p5",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id=tool_name,
            operation=operation,
            workspace=str(ws),
            destination=str(ws / "copied_proj") if tool_name == "copy_path" else None,
            argument_digest=compute_canonical_digest(payload),
            issued_at=datetime.now(timezone.utc).isoformat(),
            expires_at=(datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat(),
        )

    if not link_created:
        # Fallback if Windows process lacks SeCreateSymbolicLinkPrivilege: simulate reparse attribute on child
        from personal_ai.integrations.computer import executor as exec_mod

        fake_child = src_dir / "nested_junction"
        fake_child.mkdir()
        orig_check = exec_mod._is_reparse_or_link
        try:
            exec_mod._is_reparse_or_link = lambda p: (p == fake_child) or orig_check(p)
            copy_args = {"source_path": "proj", "dest_path": "copied_proj"}
            copy_res = executor.execute_tool(
                tool_name="copy_path",
                operation="execute",
                target_resource="workspace",
                arguments=copy_args,
                grant=_make_grant("copy_path", "execute", copy_args),
                redeem_fn=_allow_redeem,
            )
            assert copy_res.success is False
            assert "junction" in (copy_res.error_message or "").lower()
        finally:
            exec_mod._is_reparse_or_link = orig_check
    else:
        copy_args = {"source_path": "proj", "dest_path": "copied_proj"}
        copy_res = executor.execute_tool(
            tool_name="copy_path",
            operation="execute",
            target_resource="workspace",
            arguments=copy_args,
            grant=_make_grant("copy_path", "execute", copy_args),
            redeem_fn=_allow_redeem,
        )
        assert copy_res.success is False
        assert "junction" in (copy_res.error_message or "").lower() or "symlink" in (copy_res.error_message or "").lower()

    # PowerShell: sanitized env (no secret env vars), token redaction in stdout, process-tree timeout
    ps_exe = shutil.which("powershell.exe") or shutil.which("powershell")
    if ps_exe and os.name == "nt":
        os.environ["PERSONAL_AI_OPERATOR_TOKEN"] = "ps-secret-leak-check"
        try:
            ok_args = {"command": "Write-Output \"ENV=$($env:PERSONAL_AI_OPERATOR_TOKEN) TOK=ghp_SecretTokenValue123456\""}
            # Allow for a cold Windows PowerShell start on hosted runners.
            started = time.monotonic()
            ok_res = executor.execute_tool(
                tool_name="run_powershell",
                operation="execute",
                target_resource="workspace",
                arguments=ok_args,
                grant=_make_grant("run_powershell", "execute", ok_args),
                redeem_fn=_allow_redeem,
                timeout_sec=30.0,
            )
            elapsed = time.monotonic() - started
            if not ok_res.success:
                details = ok_res.output or {}
                pytest.fail(
                    f"PowerShell redaction probe failed after {elapsed:.2f}s "
                    f"(timeout=30s, timed_out={details.get('timed_out')}, "
                    f"returncode={details.get('returncode')})"
                )
            assert "ps-secret-leak-check" not in ok_res.output["stdout"]
            assert "ghp_SecretTokenValue123456" not in ok_res.output["stdout"]
            assert REDACTED in ok_res.output["stdout"]

            slow_args = {"command": "Start-Sleep -Seconds 15"}
            timeout_res = executor.execute_tool(
                tool_name="run_powershell",
                operation="execute",
                target_resource="workspace",
                arguments=slow_args,
                grant=_make_grant("run_powershell", "execute", slow_args),
                redeem_fn=_allow_redeem,
                timeout_sec=0.4,
            )
            assert timeout_res.success is False
            assert timeout_res.output["timed_out"] is True
        finally:
            os.environ.pop("PERSONAL_AI_OPERATOR_TOKEN", None)

# Sentinel Personal AI

A security-first personal multi-agent assistant platform for Windows 10/11 (**Python >=3.11**) integrated end-to-end with the independent **SentinelAgent** service (**Python >=3.13**) over Service Contract v1 (`/api/v1/security/*`).

All six specialized agents are implemented and active:
1. **Personal Computer Agent (`computer-agent`)** — workspace-restricted file ops (`create_directory`, `write_file`, `read_file`, `edit_file`, `move_path`, `copy_path`, `search_files`, `inspect_project`, `scaffold_project` for Python/JS/TS, `list_workspace`, `delete_file`), sanitized `run_tests`, allowlisted `launch_app`, `search_docs`, and approval-gated `run_powershell` (tree-kill timeout + output redaction; heuristic screen only, not an OS sandbox).
2. **Email Agent (`email-agent`)** — local mock inbox/drafts + Gmail OAuth 2.0 & Microsoft Graph OAuth 2.0 adapters (`ProtectedSecretStore` DPAPI/`AES-256-GCM` vault), search, summarization, draft create/edit/send (`GET /api/email/oauth/callback` browser handler is not yet implemented).
3. **Messaging Agent (`messaging-agent`)** — local Telegram sandbox + Telegram Bot API adapter (`X-Telegram-Bot-Api-Secret-Token` webhook check, 429 retry) + `WhatsAppBusinessProvider` (stub interface), conversation summarization, and strictly approval-gated `messaging_send` / `messaging_schedule`.
4. **Telegram Mobile Command Centre (`integrations/telegram/`)** — single authorized Telegram bot operating over local long polling (configurable for webhooks later) routing slash commands and natural-language requests through the Command Centre across all 6 agents with persistent `update_id` deduplication, SQLite notification outbox retries, and a mandatory **Two-Step Human Approval** flow.
4. **Daily Assistant (`daily-agent`)** — SQLite-backed timezone-aware (`zoneinfo` + `tzdata`) tasks, recurrences, overdue detection, persistent background reminder scheduling, calendar events, daily briefings, and weekly summaries.
5. **Knowledge Agent (`knowledge-agent`)** — local SQLite + FTS5 knowledge base supporting TXT, Markdown, CSV, PDF (`pypdf` with page citations), and DOCX (`python-docx`), SHA-256 deduplication, grounded Q&A separating facts from assumptions, and gated deletion.
6. **Voice & Call Agent (`voice-agent`)** — local-first STT (Whisper CLI / WAV / text fallback), Windows `System.Speech` TTS with headless fallback, voice Command Centre dispatch, and gated disabled-by-default telephony with AI disclosure.

## Windows PowerShell Setup (Separate Repositories & Environments)

Keep both repositories and their Python virtual environments separate (`sentinelagent` requires Python `>=3.13`; `sentinel-personal-ai` targets Python `>=3.11`):

```powershell
# Terminal 1 — SentinelAgent (Python >=3.13)
cd sentinelagent
py -3.14 -m venv .venv   # or py -3.13
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env

# Terminal 2 — Sentinel Personal AI (Python 3.11)
cd ..\sentinel-personal-ai
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

Database schema migrations (`001`–`008`) and FTS5 tables initialize automatically on first startup of `PersonalAICommandCentre` / `SQLiteStore`. Never store SQLite DB files on network shares (SMB/NFS) where WAL locking is unsupported.

## Reproducible Local Startup & Shutdown (Service Contract v1 HTTP Mode)

**One-Command Startup (Recommended for Local Windows Development):**

```powershell
cd sentinel-personal-ai
.\scripts\start_local_system.ps1
```

That launcher validates both `.env` files, safely provisions any missing runtime HMAC secrets or Ed25519 key bindings without overwriting existing tokens, starts **SentinelAgent** (`127.0.0.1:8765`), waits until both `/health` (`200`) and authenticated `/api/v1/security/capabilities` (`200`) pass, and then launches **Personal AI** (`127.0.0.1:8890` + Telegram long polling). You can also run read-only pre-flight validation anytime:

```powershell
.\.venv\Scripts\python.exe -m personal_ai.config.local_setup --sentinel-dir ..\sentinelagent --validate
```

**Manual Two-Terminal Startup:**

1. Configure matching tokens, runtime HMAC secrets, and `SENTINEL_OPERATOR_PUBLIC_KEYS_JSON` in `.env` (auto-loaded by `scripts\run_audited_runtime.py`) and start **SentinelAgent** in Terminal 1 (`sentinelagent/`):

```powershell
$env:NO_PROXY = "127.0.0.1,localhost"
$env:SENTINEL_REQUIRE_AUTH = "true"
# Configure SENTINEL_API_TOKEN, SENTINEL_ADMIN_TOKEN, SENTINEL_RUNTIME_SECRETS_JSON,
# and SENTINEL_OPERATOR_PUBLIC_KEYS_JSON (from data/operator_ed25519.pub.json or your prod key) in .env
.\.venv\Scripts\python.exe scripts\run_audited_runtime.py --host 127.0.0.1 --port 8765 --state-dir .sentinel-state --config config\personal-ai-agents.example.json --no-coordination-db --batch-size 1
```

2. Verify SentinelAgent health: `Invoke-RestMethod http://127.0.0.1:8765/health` (returns `{"status": "ok"}`).

3. Start **Sentinel Personal AI** in Terminal 2 (`sentinel-personal-ai/`) as a **single process** (`--workers 1` default):

```powershell
$env:NO_PROXY = "127.0.0.1,localhost"
$env:PERSONAL_AI_SECURITY_MODE = "http"
$env:PERSONAL_AI_SENTINEL_BASE_URL = "http://127.0.0.1:8765"
# Configure PERSONAL_AI_SENTINEL_API_TOKEN and matching runtime HMAC secrets in .env
.\.venv\Scripts\python.exe -m personal_ai.main
```

4. Open `http://127.0.0.1:8890/`, paste the printed operator token (or your configured `PERSONAL_AI_OPERATOR_TOKEN`), and verify `/api/health` reports `healthy`. Optionally set `TELEGRAM_ENABLED=true`, `TELEGRAM_POLLING_ENABLED=true`, `TELEGRAM_BOT_TOKEN=<bot-token>`, `TELEGRAM_ALLOWED_USER_IDS=<your-numeric-id>`, and `TELEGRAM_ALLOWED_CHAT_IDS=<your-numeric-id>` in `.env` before starting Terminal 2 to control Personal AI from Telegram.

5. **Clean Shutdown:** Press `Ctrl+C` in Terminal 2 first so FastAPI lifespan cleanly stops `BackgroundSchedulingWorker`, checkpoints WAL, and closes SQLite, then `Ctrl+C` in Terminal 1 to close SentinelAgent's `PersistentAuditTrail` and SQLite grant store.

## Production Configuration & Key Rotation

When `PERSONAL_AI_ENVIRONMENT=production`:
- `PERSONAL_AI_OPERATOR_TOKEN` and `PERSONAL_AI_SESSION_SECRET` are **mandatory** (`Settings.from_env()` fails closed if unset).
- `PERSONAL_AI_SECURITY_MODE` **must** be `http` (`mock` security mode is rejected).
- `PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64` / `_PEM` (or pre-provisioned `PERSONAL_AI_OPERATOR_SIGNING_KEY_PATH`) is **mandatory** (dev auto-generation is disabled).
- Deploy **single-process (`--workers 1`)**, bind locally (`127.0.0.1`), and place a TLS reverse proxy in front of any non-loopback listener with `SENTINEL_REQUIRE_AUTH=true`.

**Zero-Downtime Ed25519 Key Rotation:**
1. Add the new public key (`"operator-key-2": "<b64>"`) alongside `"operator-key-1"` in SentinelAgent's `SENTINEL_OPERATOR_PUBLIC_KEYS_JSON` and reload SentinelAgent.
2. Update `PERSONAL_AI_OPERATOR_KEY_ID=operator-key-2` and `PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64` on Personal AI and restart it. Active pre-approved `operator-key-1` proofs and new `operator-key-2` approvals both verify cleanly until `operator-key-1` proofs expire.

## Backup and Restore Procedure

Use `SQLiteStore.create_backup()`, `verify_backup()`, and `restore_from_backup()` (never raw-copy an active WAL `.db` file while running):

```powershell
.\.venv\Scripts\python.exe -c "from personal_ai.database.sqlite_store import SQLiteStore; s = SQLiteStore('data/personal_ai.db'); print(s.create_backup('data/backups/personal_ai.bak.db')); s.close()"
.\.venv\Scripts\python.exe -c "from personal_ai.database.sqlite_store import SQLiteStore; print(SQLiteStore.verify_backup('data/backups/personal_ai.bak.db'))"
```

Restore atomically with pre-restore preservation (`restore_from_backup` verifies SHA-256 manifest + `PRAGMA integrity_check` before swapping and saves `.pre-restore.bak`):

```powershell
.\.venv\Scripts\python.exe -c "from personal_ai.database.sqlite_store import SQLiteStore; print(SQLiteStore.restore_from_backup('data/backups/personal_ai.bak.db', 'data/personal_ai.db'))"
```

## Verification Commands

```powershell
$env:NO_PROXY = "127.0.0.1,localhost"
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\python.exe -m pip check
```

## Documentation Index

- [Implementation Status](IMPLEMENTATION_STATUS.md) · [Architecture](docs/ARCHITECTURE.md) · [Security Policy](SECURITY.md) · [API & External Integrations](docs/API_AND_INTEGRATIONS.md)

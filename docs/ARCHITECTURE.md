# Architecture — Sentinel Personal AI

## Module Responsibilities

- `personal_ai.config.settings`: Environment & `.env` configuration loader with workspace, timezone, vault path, worker intervals, and production fail-closed checks (`OPERATOR_TOKEN`, `SESSION_SECRET`, `SECURITY_MODE=http`).
- `personal_ai.security`:
  - `redaction`: Secret masking (`redact_text`, `redact_data`, `SecretRedactingFilter`) covering explicit secrets, Telegram `/bot...` tokens, PEM private keys, and URL token query parameters.
  - `secret_store`: `ProtectedSecretStore` (Windows DPAPI on Windows, `AES-256-GCM` fallback with atomic file swap, plus legacy `hmac:` read compatibility).
  - `operator_signing`: `OperatorApprovalSigner` Ed25519 signing keys (stored outside SQLite; required in production).
- `personal_ai.database.sqlite_store`: Versioned SQLite store (`001`–`008` atomic `BEGIN IMMEDIATE` migrations with idempotent column checks + FTS5 tables), `WAL` + `synchronous=FULL` + `foreign_keys=ON`, reentrant `execution_guard`, tasks, per-step `agent_id`/`depends_on`, deduplicated approvals, execution receipts, pending outcomes, `scheduled_messages`, `background_worker_state`, `telegram_processed_updates`, `telegram_approval_sessions`, `telegram_notifications`, `telegram_bot_state`, `telegram_user_sessions`, `integrity_check()`, WAL-checkpointed `create_backup()`/`.manifest.json`, fail-closed `verify_backup()`/`restore_from_backup()`, and bounded `prune_audit_events()`.
- `personal_ai.integrations.sentinelagent.client`: Typed `SecurityClient` interface (`HttpSentinelAgentClient` + `MockSentinelAgentClient`) covering `health`, `capabilities`, `check_edge`, `deliver_message`, `authorize_action`, `redeem_grant`, and `record_outcome` across all six specialized agent runtimes plus `command-centre` and `windows-executor`.
- `personal_ai.core`:
  - `agent_registry` & `tool_registry`: Active manifests & persisted enable/disable state for all 6 agents + tool definitions.
  - `approvals`, `permissions`, `audit`, `task_manager`, `model_manager`: Operator-only Ed25519 approvals, SentinelAgent mediation, trace-searchable redacted audit logs, step/plan persistence.
  - `scheduler.worker`: `BackgroundSchedulingWorker` running in FastAPI lifespan for atomic lease-claimed reminder & scheduled-message polling, stale-claim recovery, and clean shutdown (single uvicorn worker process `--workers 1`).
  - `orchestrator`: Multi-agent LangGraph `StateGraph` resolving per-step agents, dynamic `{{step:<id>.<field>}}` output interpolation, execution-receipt crash recovery, approval gating, grant redemption, and outcome reconciliation.
  - `command_processor`: Composes all managers, providers, and 6 specialized agents behind execution locks and classifies operational health (`healthy`, `degraded`, `unavailable`, `failed`).
- `personal_ai.agents` & domain integrations:
  - `computer`: `WindowsWorkspaceExecutor` (files, edit/move/copy with nested link checks, search/inspect, Python/JS/TS scaffold, pytest, apps, approval-gated PowerShell with process-tree timeout & output redaction).
  - `email`: `MockEmailProvider`, `GmailOAuthProvider`, `MicrosoftGraphEmailProvider` (with atomic workspace attachment writes).
  - `messaging`: `MockMessagingProvider`, `TelegramBotProvider`, `WhatsAppBusinessProvider` (stub interface), `ScheduledMessagingService`.
  - `telegram`: `TelegramBotApiClient` (`httpx` long polling & Bot API), `TelegramTwoStepApprovalCoordinator`, `TelegramMobileCommandCentre`, `TelegramPollingWorker`.
  - `daily`: `DailyAssistantStore` (recurring tasks, timezone reminders, events, briefings).
  - `knowledge`: `KnowledgeStore` (TXT/MD/CSV/PDF/DOCX ingestion, FTS5 search, grounded Q&A).
  - `voice`: `VoiceService` (`FallbackVoiceProvider`, `WindowsSystemSpeechProvider`, `GatedTelephonyProvider`).
- `personal_ai.api` & `personal_ai.frontend`: Single-process FastAPI server (`--workers 1`) + 11-tab dark dashboard UI.

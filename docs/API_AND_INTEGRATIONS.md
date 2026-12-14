# API & External Integrations Guide

## Ollama (Local LLM)

1. Install Ollama for Windows and pull a compact model suited for 16 GB RAM / 4 GB VRAM:
   `ollama pull qwen2.5:3b-instruct`
2. Configure `.env`:
   - `PERSONAL_AI_MODEL_PROVIDER=ollama`
   - `PERSONAL_AI_OLLAMA_BASE_URL=http://127.0.0.1:11434`
   - `PERSONAL_AI_OLLAMA_MODEL=qwen2.5:3b-instruct`
3. The adapter checks for the configured tag in /api/tags. Use an explicit model tag.
4. The local rules propose operations for recognized requests. Ollama checks intent,
   first agent and ordered tools with a strict JSON schema. Unsupported requests and
   greetings generate no executable steps. A rejection stops the plan. Malformed
   responses get bounded retries. Conflicting routes fail closed.
5. Application code keeps the original arguments, dependencies and approval policies.
   PermissionManager and SentinelAgent still decide execution. Model text cannot add
   parameters. This mode only handles requests supported by the rule planner.
6. Test the local model with synthetic inputs before enabling it. The configured
   Ollama server receives the command text. Keep the endpoint on loopback.

## Email OAuth Setup (Gmail & Microsoft Graph)

### Mock Mode (Default)
- `PERSONAL_AI_EMAIL_PROVIDER=mock` uses a seeded SQLite inbox and local draft storage. No network calls are made.

### Gmail OAuth 2.0
1. Set `PERSONAL_AI_EMAIL_PROVIDER=gmail`, `PERSONAL_AI_GMAIL_CLIENT_ID`, `PERSONAL_AI_GMAIL_CLIENT_SECRET`, and redirect URI `http://127.0.0.1:8890/api/email/oauth/callback`.
2. Minimal scopes requested: `gmail.readonly` and `gmail.compose`.
3. Call `POST /api/email/oauth/authorize` (authenticated) to generate the consent URL, then pass the returned authorization code into `GmailOAuthProvider.exchange_code(...)`. Note: `GET /api/email/oauth/callback` browser redirect handling is **not yet implemented** (`404`). Tokens are sealed in `data/secrets.vault.json` via Windows DPAPI (`AES-256-GCM` fallback).

### Microsoft Graph OAuth 2.0
- Set `PERSONAL_AI_EMAIL_PROVIDER=microsoft`, `PERSONAL_AI_MICROSOFT_CLIENT_ID`, `PERSONAL_AI_MICROSOFT_CLIENT_SECRET`, and `PERSONAL_AI_MICROSOFT_TENANT_ID`.
- Minimal scopes: `offline_access`, `Mail.Read`, `Mail.ReadWrite`, `Mail.Send`.
- Verified via `httpx.MockTransport` HTTP protocol tests; live Microsoft tenant OAuth remains blocked without external app credentials.

## Messaging (Telegram & WhatsApp Business)

### Telegram
- Sandbox default: `PERSONAL_AI_MESSAGING_PROVIDER=mock`.
- Live Bot API: set `PERSONAL_AI_MESSAGING_PROVIDER=telegram`, `PERSONAL_AI_TELEGRAM_BOT_TOKEN`, and `PERSONAL_AI_TELEGRAM_WEBHOOK_SECRET`.
- Inbound webhooks at `POST /api/messaging/telegram/webhook` verify `X-Telegram-Bot-Api-Secret-Token` using constant-time comparison. Outbound `messaging_send` and `messaging_schedule` require operator approval + idempotency key.
- Protocol limitation: Telegram Bot API has no server-side `idempotency_key`; if a network socket timeout occurs after Telegram accepts the message, delivery state is locally ambiguous and automatic retries risk duplicate remote delivery.

### Telegram Mobile Command Centre (Long Polling Default)
- Enable the single bot mobile interface via `TELEGRAM_ENABLED=true`, `TELEGRAM_POLLING_ENABLED=true`, `TELEGRAM_BOT_TOKEN=<token>`, `TELEGRAM_ALLOWED_USER_IDS=<numeric_id>`, and optional `TELEGRAM_ALLOWED_CHAT_IDS=<numeric_id>`.
- Long polling runs locally in `TelegramPollingWorker` inside FastAPI lifespan without requiring public inbound ports or webhooks. Set `TELEGRAM_POLLING_ENABLED=false` and `TELEGRAM_WEBHOOK_SECRET=<secret>` to receive updates via `POST /api/messaging/telegram/webhook`.
- Strictly authenticates numeric Telegram user IDs in private chats, deduplicates `update_id`s in SQLite (`telegram_processed_updates`), rate-limits commands, and buffers outbound notifications (`telegram_notifications`) across transient `429 Retry-After` / `5xx` errors.
- Sensitive operations require **Two-Step Human Approval** (`pending_review` -> `stage1_reviewed` -> `confirmed`) across two distinct callback/update actions before Ed25519 signing and SentinelAgent authorization.
- Dashboard/API status endpoints: `GET /api/telegram/status`, `POST /api/telegram/poll-once`, `POST /api/telegram/notifications/flush`, and `POST /api/voice/incoming-call`.

### WhatsApp Business Cloud API
- **Not implemented (stub only):** `WhatsAppBusinessProvider` defines the interface contract and rejects unconfigured sends (`status` returns `connected: false`). Direct WhatsApp delivery and live webhooks are not implemented.

## Local Voice & Gated Telephony

- `PERSONAL_AI_VOICE_PROVIDER=windows_speech` uses `.NET System.Speech.Synthesis.SpeechSynthesizer` when `speak_aloud=true` on Windows, falling back gracefully to rendered text when headless.
- Optional Whisper CLI path: `PERSONAL_AI_WHISPER_CLI_PATH=C:\path\to\whisper-cli.exe`.
- Outbound calls (`voice_make_call`) remain disabled by policy (`PERSONAL_AI_TELEPHONY_ENABLED=false`), require explicit AI disclosure, and require operator approval.

"""Application settings loader with safe defaults and Windows workspace normalization."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator


def _parse_list_env(raw: str | None, *, default: tuple[str, ...]) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return default
    parts = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
    return tuple(parts) if parts else default


def _parse_bool_env(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _strip_env_value(raw: str | None) -> str:
    if raw is None:
        return ""
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
        val = val[1:-1].strip()
    return val


def _parse_int_list_env(raw: str | None, *, var_name: str) -> tuple[int, ...]:
    if not raw or not raw.strip():
        return ()
    out: list[int] = []
    for part in raw.replace(";", ",").split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        try:
            out.append(int(cleaned))
        except ValueError as exc:
            raise ValueError(
                f"{var_name} must contain numeric Telegram IDs only (got {cleaned!r})"
            ) from exc
    return tuple(dict.fromkeys(out))


def _first_env(*names: str, default: str = "") -> str:
    for name in names:
        val = os.getenv(name)
        if val is not None and val.strip() != "":
            return val.strip()
    return default


class Settings(BaseModel):
    """Typed runtime configuration for Sentinel Personal AI."""

    base_dir: Path = Field(default_factory=lambda: Path.cwd())
    host: str = "127.0.0.1"
    port: int = 8890
    environment: Literal["development", "test", "production"] = "development"
    db_path: Path = Field(default_factory=lambda: Path("data/personal_ai.db"))
    log_level: str = "INFO"

    # Local UI/API auth
    operator_token: str = Field(default_factory=lambda: secrets.token_urlsafe(24))
    operator_token_ephemeral: bool = True
    session_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    operator_key_id: str = "operator-key-1"
    operator_signing_key_path: Path = Field(default_factory=lambda: Path("data/operator_ed25519.key"))
    operator_private_key_b64: str | None = None
    operator_private_key_pem: str | None = None

    # Computer Agent boundaries
    allowed_workspaces: tuple[Path, ...] = Field(
        default_factory=lambda: (Path("workspaces"),)
    )
    allowed_apps: tuple[str, ...] = ("notepad", "code", "antigravity")

    # SentinelAgent integration settings
    security_mode: Literal["mock", "http"] = "mock"
    sentinel_base_url: str = "http://127.0.0.1:8765"
    sentinel_api_token: str | None = None
    sentinel_sender_secret: str | None = None
    sentinel_runtime_secrets: dict[str, str] = Field(default_factory=dict)
    sentinel_expected_service_id: str = "sentinelagent"
    sentinel_connect_timeout_sec: float = 1.0
    sentinel_decision_timeout_sec: float = 3.0
    grant_ttl_sec: float = 30.0
    approval_ttl_seconds: float = 1800.0
    security_fail_closed: bool = True

    # Background scheduler & worker reliability settings
    background_workers_enabled: bool = True
    worker_poll_interval_sec: float = 1.0
    worker_claim_lease_sec: float = 30.0
    worker_retry_base_backoff_sec: float = 1.0
    worker_retry_max_backoff_sec: float = 60.0
    reminder_max_attempts: int = 3
    scheduled_message_max_attempts: int = 5

    # Model provider settings
    model_provider: Literal["mock", "ollama", "openai_compat", "gemini"] = "mock"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b-instruct"
    model_timeout_sec: float = 30.0
    model_max_retries: int = 2
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str | None = None
    openai_base_url: str | None = None
    openai_model: str | None = None

    # Agent & Personal Ecosystem Configuration
    timezone: str = "UTC"
    secrets_vault_path: Path = Field(default_factory=lambda: Path("data/secrets.vault.json"))

    # Email Agent settings
    email_provider: Literal["mock", "gmail", "microsoft"] = "mock"
    gmail_client_id: str | None = None
    gmail_client_secret: str | None = None
    gmail_redirect_uri: str = "http://127.0.0.1:8890/api/email/oauth/callback"
    microsoft_client_id: str | None = None
    microsoft_client_secret: str | None = None
    microsoft_tenant_id: str = "common"
    microsoft_redirect_uri: str | None = None

    # Messaging Agent & Telegram Mobile Command Centre settings
    messaging_provider: Literal["mock", "telegram", "whatsapp"] = "mock"
    telegram_enabled: bool = False
    telegram_polling_enabled: bool = True
    telegram_bot_token: str | None = None
    telegram_allowed_user_ids: tuple[int, ...] = ()
    telegram_allowed_chat_ids: tuple[int, ...] = ()
    telegram_webhook_secret: str | None = None
    telegram_poll_timeout_sec: int = 25
    telegram_poll_interval_sec: float = 0.5
    telegram_callback_ttl_sec: float = 900.0
    telegram_rate_limit_max_commands: int = 30
    telegram_rate_limit_window_sec: float = 60.0
    telegram_incoming_call_timeout_sec: float = 30.0
    telegram_notifications_enabled: bool = True
    telegram_notify_level: Literal["all", "important", "critical"] = "important"
    whatsapp_access_token: str | None = None
    whatsapp_phone_number_id: str | None = None

    # Voice & Call Agent settings
    voice_provider: Literal["fallback", "windows_speech"] = "windows_speech"
    whisper_cli_path: str | None = None
    telephony_enabled: bool = False

    @field_validator("port")
    @classmethod
    def _validate_port(cls, v: int) -> int:
        if not (0 <= v <= 65535):
            raise ValueError("port must be between 0 and 65535")
        return v

    @field_validator(
        "sentinel_connect_timeout_sec",
        "sentinel_decision_timeout_sec",
        "grant_ttl_sec",
        "approval_ttl_seconds",
        "worker_poll_interval_sec",
        "worker_claim_lease_sec",
        "worker_retry_base_backoff_sec",
        "worker_retry_max_backoff_sec",
    )
    @classmethod
    def _validate_positive_float(cls, v: float) -> float:
        if v <= 0:
            raise ValueError("timeout/ttl/interval must be positive")
        return v

    @field_validator(
        "reminder_max_attempts",
        "scheduled_message_max_attempts",
        "telegram_poll_timeout_sec",
        "telegram_rate_limit_max_commands",
    )
    @classmethod
    def _validate_positive_int(cls, v: int) -> int:
        if v < 1:
            raise ValueError("value must be at least 1")
        return v

    @field_validator(
        "telegram_poll_interval_sec",
        "telegram_callback_ttl_sec",
        "telegram_rate_limit_window_sec",
        "telegram_incoming_call_timeout_sec",
    )
    @classmethod
    def _validate_telegram_positive_float(cls, v: float) -> float:
        if v <= 0:
            raise ValueError("telegram interval/timeout must be positive")
        return v

    def resolved_db_path(self) -> Path:
        if self.db_path == Path(":memory:") or str(self.db_path) == ":memory:":
            return Path(":memory:")
        return (self.base_dir / self.db_path).resolve() if not self.db_path.is_absolute() else self.db_path.resolve()

    def resolved_workspaces(self) -> tuple[Path, ...]:
        out: list[Path] = []
        for ws in self.allowed_workspaces:
            p = (self.base_dir / ws).resolve() if not ws.is_absolute() else ws.resolve()
            out.append(p)
        return tuple(out)

    def resolved_vault_path(self) -> Path:
        return (
            (self.base_dir / self.secrets_vault_path).resolve()
            if not self.secrets_vault_path.is_absolute()
            else self.secrets_vault_path.resolve()
        )

    def resolved_operator_signing_key_path(self) -> Path:
        return (
            (self.base_dir / self.operator_signing_key_path).resolve()
            if not self.operator_signing_key_path.is_absolute()
            else self.operator_signing_key_path.resolve()
        )

    def secret_values(self) -> tuple[str, ...]:
        """Return configured non-empty secret strings for log/audit redaction."""
        candidates = [
            self.operator_token,
            self.session_secret,
            self.operator_private_key_b64,
            self.operator_private_key_pem,
            self.sentinel_api_token,
            self.sentinel_sender_secret,
            self.gemini_api_key,
            self.openai_api_key,
            self.gmail_client_secret,
            self.microsoft_client_secret,
            self.telegram_bot_token,
            self.telegram_webhook_secret,
            self.whatsapp_access_token,
            *self.sentinel_runtime_secrets.values(),
        ]
        return tuple(c for c in candidates if isinstance(c, str) and len(c) >= 4)

    @classmethod
    def from_env(cls, *, base_dir: Path | None = None, env_file: Path | None = None) -> Settings:
        """Load settings from optional .env file and environment variables."""
        root = (base_dir or Path.cwd()).resolve()
        target_env = env_file or (root / ".env")
        if target_env.is_file():
            load_dotenv(target_env, override=False)

        raw_op_token = _strip_env_value(os.getenv("PERSONAL_AI_OPERATOR_TOKEN"))
        raw_session = _strip_env_value(os.getenv("PERSONAL_AI_SESSION_SECRET"))
        env_mode = os.getenv("PERSONAL_AI_ENVIRONMENT", "development").strip().lower()
        if env_mode not in {"development", "test", "production"}:
            env_mode = "development"

        if env_mode == "production":
            if not raw_op_token:
                raise ValueError("PERSONAL_AI_OPERATOR_TOKEN must be set in production mode")
            if not raw_session:
                raise ValueError("PERSONAL_AI_SESSION_SECRET must be set in production mode")

        raw_workspaces = _parse_list_env(
            os.getenv("PERSONAL_AI_ALLOWED_WORKSPACES"),
            default=("workspaces",),
        )
        raw_apps = _parse_list_env(
            os.getenv("PERSONAL_AI_ALLOWED_APPS"),
            default=("notepad", "code", "antigravity"),
        )

        sec_mode = os.getenv("PERSONAL_AI_SECURITY_MODE", "mock").strip().lower()
        if sec_mode not in {"mock", "http"}:
            raise ValueError("PERSONAL_AI_SECURITY_MODE must be 'mock' or 'http'")
        if env_mode == "production" and sec_mode != "http":
            raise ValueError("PERSONAL_AI_SECURITY_MODE must be 'http' in production mode")

        model_prov = os.getenv("PERSONAL_AI_MODEL_PROVIDER", "mock").strip().lower()
        if model_prov not in {"mock", "ollama", "openai_compat", "gemini"}:
            raise ValueError("Unsupported PERSONAL_AI_MODEL_PROVIDER")

        raw_runtime_secrets: dict[str, str] = {}
        raw_rt_json = _strip_env_value(os.getenv("PERSONAL_AI_SENTINEL_RUNTIME_SECRETS_JSON"))
        if raw_rt_json:
            parsed_rt = json.loads(raw_rt_json)
            if not isinstance(parsed_rt, dict):
                raise ValueError("PERSONAL_AI_SENTINEL_RUNTIME_SECRETS_JSON must be a JSON object")
            for k, v in parsed_rt.items():
                if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                    raw_runtime_secrets[k.strip()] = v.strip()
        for env_key, runtime_id in (
            ("PERSONAL_AI_RUNTIME_COMMAND_CENTRE_SECRET", "runtime-command-centre"),
            ("PERSONAL_AI_RUNTIME_COMPUTER_SECRET", "runtime-computer-agent"),
            ("PERSONAL_AI_RUNTIME_EMAIL_SECRET", "runtime-email-agent"),
            ("PERSONAL_AI_RUNTIME_MESSAGING_SECRET", "runtime-messaging-agent"),
            ("PERSONAL_AI_RUNTIME_DAILY_SECRET", "runtime-daily-agent"),
            ("PERSONAL_AI_RUNTIME_KNOWLEDGE_SECRET", "runtime-knowledge-agent"),
            ("PERSONAL_AI_RUNTIME_VOICE_SECRET", "runtime-voice-agent"),
            ("PERSONAL_AI_EXECUTOR_SECRET", "runtime-executor"),
        ):
            val = _strip_env_value(os.getenv(env_key))
            if val:
                raw_runtime_secrets[runtime_id] = val

        email_prov = os.getenv("PERSONAL_AI_EMAIL_PROVIDER", "mock").strip().lower()
        if email_prov not in {"mock", "gmail", "microsoft"}:
            email_prov = "mock"
        msg_prov = os.getenv("PERSONAL_AI_MESSAGING_PROVIDER", "mock").strip().lower()
        if msg_prov not in {"mock", "telegram", "whatsapp"}:
            msg_prov = "mock"
        voice_prov = os.getenv("PERSONAL_AI_VOICE_PROVIDER", "windows_speech").strip().lower()
        if voice_prov not in {"fallback", "windows_speech"}:
            voice_prov = "windows_speech"

        return cls(
            base_dir=root,
            host=os.getenv("PERSONAL_AI_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=int(os.getenv("PERSONAL_AI_PORT", "8890")),
            environment=env_mode,  # type: ignore[arg-type]
            db_path=Path(os.getenv("PERSONAL_AI_DB_PATH", "data/personal_ai.db")),
            log_level=os.getenv("PERSONAL_AI_LOG_LEVEL", "INFO").strip().upper() or "INFO",
            operator_token=raw_op_token or secrets.token_urlsafe(24),
            operator_token_ephemeral=not bool(raw_op_token),
            session_secret=raw_session or secrets.token_urlsafe(32),
            operator_key_id=os.getenv("PERSONAL_AI_OPERATOR_KEY_ID", "operator-key-1").strip() or "operator-key-1",
            operator_signing_key_path=Path(
                os.getenv("PERSONAL_AI_OPERATOR_SIGNING_KEY_PATH", "data/operator_ed25519.key")
            ),
            operator_private_key_b64=os.getenv("PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64") or None,
            operator_private_key_pem=os.getenv("PERSONAL_AI_OPERATOR_PRIVATE_KEY_PEM") or None,
            allowed_workspaces=tuple(Path(w) for w in raw_workspaces),
            allowed_apps=tuple(a.lower() for a in raw_apps),
            security_mode=sec_mode,  # type: ignore[arg-type]
            sentinel_base_url=os.getenv("PERSONAL_AI_SENTINEL_BASE_URL", "http://127.0.0.1:8765").rstrip("/"),
            sentinel_api_token=_strip_env_value(os.getenv("PERSONAL_AI_SENTINEL_API_TOKEN")) or None,
            sentinel_sender_secret=_strip_env_value(os.getenv("PERSONAL_AI_SENTINEL_SENDER_SECRET")) or None,
            sentinel_runtime_secrets=raw_runtime_secrets,
            sentinel_expected_service_id=os.getenv("PERSONAL_AI_SENTINEL_SERVICE_ID", "sentinelagent").strip() or "sentinelagent",
            sentinel_connect_timeout_sec=float(os.getenv("PERSONAL_AI_SENTINEL_CONNECT_TIMEOUT_SEC", "1.0")),
            sentinel_decision_timeout_sec=float(os.getenv("PERSONAL_AI_SENTINEL_DECISION_TIMEOUT_SEC", "3.0")),
            grant_ttl_sec=float(os.getenv("PERSONAL_AI_GRANT_TTL_SEC", "30.0")),
            approval_ttl_seconds=float(os.getenv("PERSONAL_AI_APPROVAL_TTL_SEC", "1800.0")),
            security_fail_closed=_parse_bool_env(os.getenv("PERSONAL_AI_SECURITY_FAIL_CLOSED"), default=True),
            background_workers_enabled=_parse_bool_env(
                os.getenv("PERSONAL_AI_BACKGROUND_WORKERS_ENABLED"), default=True
            ),
            worker_poll_interval_sec=float(os.getenv("PERSONAL_AI_WORKER_POLL_INTERVAL_SEC", "1.0")),
            worker_claim_lease_sec=float(os.getenv("PERSONAL_AI_WORKER_CLAIM_LEASE_SEC", "30.0")),
            worker_retry_base_backoff_sec=float(
                os.getenv("PERSONAL_AI_WORKER_RETRY_BASE_BACKOFF_SEC", "1.0")
            ),
            worker_retry_max_backoff_sec=float(
                os.getenv("PERSONAL_AI_WORKER_RETRY_MAX_BACKOFF_SEC", "60.0")
            ),
            reminder_max_attempts=int(os.getenv("PERSONAL_AI_REMINDER_MAX_ATTEMPTS", "3")),
            scheduled_message_max_attempts=int(
                os.getenv("PERSONAL_AI_SCHEDULED_MESSAGE_MAX_ATTEMPTS", "5")
            ),
            model_provider=model_prov,  # type: ignore[arg-type]
            ollama_base_url=os.getenv("PERSONAL_AI_OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/"),
            ollama_model=os.getenv("PERSONAL_AI_OLLAMA_MODEL", "qwen2.5:3b-instruct").strip(),
            model_timeout_sec=float(os.getenv("PERSONAL_AI_MODEL_TIMEOUT_SEC", "30.0")),
            model_max_retries=int(os.getenv("PERSONAL_AI_MODEL_MAX_RETRIES", "2")),
            gemini_api_key=os.getenv("PERSONAL_AI_GEMINI_API_KEY") or None,
            gemini_model=os.getenv("PERSONAL_AI_GEMINI_MODEL", "gemini-2.5-flash").strip(),
            openai_api_key=os.getenv("PERSONAL_AI_OPENAI_API_KEY") or None,
            openai_base_url=os.getenv("PERSONAL_AI_OPENAI_BASE_URL") or None,
            openai_model=os.getenv("PERSONAL_AI_OPENAI_MODEL") or None,
            timezone=os.getenv("PERSONAL_AI_TIMEZONE", "UTC").strip() or "UTC",
            secrets_vault_path=Path(os.getenv("PERSONAL_AI_SECRETS_VAULT_PATH", "data/secrets.vault.json")),
            email_provider=email_prov,  # type: ignore[arg-type]
            gmail_client_id=os.getenv("PERSONAL_AI_GMAIL_CLIENT_ID") or None,
            gmail_client_secret=os.getenv("PERSONAL_AI_GMAIL_CLIENT_SECRET") or None,
            gmail_redirect_uri=os.getenv(
                "PERSONAL_AI_GMAIL_REDIRECT_URI",
                "http://127.0.0.1:8890/api/email/oauth/callback",
            ).strip(),
            microsoft_client_id=os.getenv("PERSONAL_AI_MICROSOFT_CLIENT_ID") or None,
            microsoft_client_secret=os.getenv("PERSONAL_AI_MICROSOFT_CLIENT_SECRET") or None,
            microsoft_tenant_id=os.getenv("PERSONAL_AI_MICROSOFT_TENANT_ID", "common").strip() or "common",
            microsoft_redirect_uri=os.getenv("PERSONAL_AI_MICROSOFT_REDIRECT_URI") or None,
            messaging_provider=msg_prov,  # type: ignore[arg-type]
            telegram_enabled=_parse_bool_env(
                _first_env("TELEGRAM_ENABLED", "PERSONAL_AI_TELEGRAM_ENABLED"),
                default=False,
            ),
            telegram_polling_enabled=_parse_bool_env(
                _first_env("TELEGRAM_POLLING_ENABLED", "PERSONAL_AI_TELEGRAM_POLLING_ENABLED"),
                default=True,
            ),
            telegram_bot_token=_strip_env_value(
                _first_env("TELEGRAM_BOT_TOKEN", "PERSONAL_AI_TELEGRAM_BOT_TOKEN")
            )
            or None,
            telegram_allowed_user_ids=_parse_int_list_env(
                _first_env("TELEGRAM_ALLOWED_USER_IDS", "PERSONAL_AI_TELEGRAM_ALLOWED_USER_IDS"),
                var_name="TELEGRAM_ALLOWED_USER_IDS",
            ),
            telegram_allowed_chat_ids=_parse_int_list_env(
                _first_env("TELEGRAM_ALLOWED_CHAT_IDS", "PERSONAL_AI_TELEGRAM_ALLOWED_CHAT_IDS"),
                var_name="TELEGRAM_ALLOWED_CHAT_IDS",
            ),
            telegram_webhook_secret=_strip_env_value(
                _first_env("TELEGRAM_WEBHOOK_SECRET", "PERSONAL_AI_TELEGRAM_WEBHOOK_SECRET")
            )
            or None,
            telegram_poll_timeout_sec=int(
                _first_env("TELEGRAM_POLL_TIMEOUT_SEC", "PERSONAL_AI_TELEGRAM_POLL_TIMEOUT_SEC", default="25")
            ),
            telegram_poll_interval_sec=float(
                _first_env("TELEGRAM_POLL_INTERVAL_SEC", "PERSONAL_AI_TELEGRAM_POLL_INTERVAL_SEC", default="0.5")
            ),
            telegram_callback_ttl_sec=float(
                _first_env("TELEGRAM_CALLBACK_TTL_SEC", "PERSONAL_AI_TELEGRAM_CALLBACK_TTL_SEC", default="900.0")
            ),
            telegram_rate_limit_max_commands=int(
                _first_env("TELEGRAM_RATE_LIMIT_MAX_COMMANDS", default="30")
            ),
            telegram_rate_limit_window_sec=float(
                _first_env("TELEGRAM_RATE_LIMIT_WINDOW_SEC", default="60.0")
            ),
            telegram_incoming_call_timeout_sec=float(
                _first_env("TELEGRAM_INCOMING_CALL_TIMEOUT_SEC", default="30.0")
            ),
            telegram_notifications_enabled=_parse_bool_env(
                _first_env("TELEGRAM_NOTIFICATIONS_ENABLED", default="true"),
                default=True,
            ),
            telegram_notify_level=(
                _first_env("TELEGRAM_NOTIFY_LEVEL", default="important").lower()
                if _first_env("TELEGRAM_NOTIFY_LEVEL", default="important").lower()
                in {"all", "important", "critical"}
                else "important"
            ),  # type: ignore[arg-type]
            whatsapp_access_token=os.getenv("PERSONAL_AI_WHATSAPP_ACCESS_TOKEN") or None,
            whatsapp_phone_number_id=os.getenv("PERSONAL_AI_WHATSAPP_PHONE_NUMBER_ID") or None,
            voice_provider=voice_prov,  # type: ignore[arg-type]
            whisper_cli_path=os.getenv("PERSONAL_AI_WHISPER_CLI_PATH") or None,
            telephony_enabled=_parse_bool_env(os.getenv("PERSONAL_AI_TELEPHONY_ENABLED"), default=False),
        )

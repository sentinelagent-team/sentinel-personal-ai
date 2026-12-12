"""Unit tests for Settings loading and secret redaction."""

from __future__ import annotations

import logging
from pathlib import Path

from personal_ai.config.local_setup import (
    provision_missing_local_credentials,
    read_env_map,
    validate_local_integration,
)
from personal_ai.config.settings import Settings
from personal_ai.security.redaction import REDACTED, SecretRedactingFilter, redact_data, redact_text


def test_settings_defaults_and_workspace_resolution(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("PERSONAL_AI_OPERATOR_TOKEN", raising=False)
    monkeypatch.delenv("PERSONAL_AI_ALLOWED_WORKSPACES", raising=False)
    monkeypatch.delenv("PERSONAL_AI_ENVIRONMENT", raising=False)

    settings = Settings.from_env(base_dir=tmp_path)
    assert settings.host == "127.0.0.1"
    assert settings.security_fail_closed is True
    assert settings.model_provider == "mock"
    assert settings.resolved_workspaces() == ((tmp_path / "workspaces").resolve(),)
    assert settings.operator_token_ephemeral is True
    assert len(settings.operator_token) >= 16

    quoted_env = tmp_path / "quoted.env"
    quoted_env.write_text(
        'PERSONAL_AI_SENTINEL_API_TOKEN="quoted-tok-123456"\n'
        "TELEGRAM_BOT_TOKEN='12345:QuotedBotToken'\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("PERSONAL_AI_SENTINEL_API_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("PERSONAL_AI_TELEGRAM_BOT_TOKEN", raising=False)
    loaded_q = Settings.from_env(base_dir=tmp_path, env_file=quoted_env)
    assert loaded_q.sentinel_api_token == "quoted-tok-123456"
    assert loaded_q.telegram_bot_token == "12345:QuotedBotToken"


def test_local_setup_validation_and_safe_provisioning(tmp_path: Path) -> None:
    pai_dir = tmp_path / "sentinel-personal-ai"
    sa_dir = tmp_path / "sentinelagent"
    pai_dir.mkdir()
    sa_dir.mkdir()

    existing_api_tok = "preserved-shared-api-token-0123456789"
    existing_tg_tok = "111222333:PreservedFakeBotToken012345"
    (sa_dir / ".env").write_text(f"SENTINEL_API_TOKEN={existing_api_tok}\n", encoding="utf-8")
    (pai_dir / ".env").write_text(
        "\n".join(
            [
                f"PERSONAL_AI_SENTINEL_API_TOKEN={existing_api_tok}",
                "PERSONAL_AI_SECURITY_MODE=mock",
                "TELEGRAM_ENABLED=true",
                f"TELEGRAM_BOT_TOKEN={existing_tg_tok}",
                "TELEGRAM_ALLOWED_USER_IDS=1957092490",
                "TELEGRAM_ALLOWED_CHAT_IDS=1957092490",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    before = validate_local_integration(personal_ai_dir=pai_dir, sentinelagent_dir=sa_dir)
    assert before["ok"] is False
    assert before["layer_a_api_auth"]["tokens_match"] is True
    assert before["layer_b_caller_hmac"]["all_matched"] is False

    prov = provision_missing_local_credentials(
        personal_ai_dir=pai_dir, sentinelagent_dir=sa_dir, ensure_live_mode=True
    )
    assert "SENTINEL_API_TOKEN" not in prov["sentinelagent_updated_keys"]
    assert "TELEGRAM_BOT_TOKEN" not in prov["personal_ai_updated_keys"]

    after = validate_local_integration(personal_ai_dir=pai_dir, sentinelagent_dir=sa_dir)
    assert after["ok"] is True
    assert after["layer_b_caller_hmac"]["configured_runtimes_count"] == 8
    assert after["layer_c_ed25519"]["public_key_matched"] is True
    assert read_env_map(sa_dir / ".env")["SENTINEL_API_TOKEN"] == existing_api_tok
    assert read_env_map(pai_dir / ".env")["TELEGRAM_BOT_TOKEN"] == existing_tg_tok


def test_redaction_strips_secrets_from_text_dict_and_logs() -> None:
    secret = "super-secret-value-9876"
    masked = redact_text(
        f"Authorization: Bearer tok_123456789 and raw={secret} sk-abcdefghijklmnop",
        extra_secrets=[secret],
    )
    assert secret not in masked
    assert "tok_123456789" not in masked
    assert "sk-abcdefghijklmnop" not in masked
    assert REDACTED in masked

    structured = redact_data(
        {
            "api_key": "my-real-api-key",
            "nested": {"operator_token": "abc", "command": f"echo {secret}"},
            "safe": "hello",
        },
        extra_secrets=[secret],
    )
    assert structured["api_key"] == REDACTED
    assert structured["nested"]["operator_token"] == REDACTED
    assert secret not in structured["nested"]["command"]
    assert structured["safe"] == "hello"

    flt = SecretRedactingFilter([secret])
    rec = logging.LogRecord("test", logging.INFO, "file.py", 1, "token=%s", (secret,), None)
    assert flt.filter(rec) is True
    assert rec.args == (REDACTED,)

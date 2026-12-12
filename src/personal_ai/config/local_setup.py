"""Safe local integration validator & missing-credential provisioner (never logs secrets)."""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
from pathlib import Path
from typing import Any

from personal_ai.config.settings import Settings
from personal_ai.security.operator_signing import load_or_create_operator_signer

REQUIRED_RUNTIME_IDS: tuple[str, ...] = (
    "runtime-command-centre",
    "runtime-computer-agent",
    "runtime-email-agent",
    "runtime-messaging-agent",
    "runtime-daily-agent",
    "runtime-knowledge-agent",
    "runtime-voice-agent",
    "runtime-executor",
)

_INDIVIDUAL_RUNTIME_ENV_KEYS: dict[str, str] = {
    "runtime-command-centre": "PERSONAL_AI_RUNTIME_COMMAND_CENTRE_SECRET",
    "runtime-computer-agent": "PERSONAL_AI_RUNTIME_COMPUTER_SECRET",
    "runtime-email-agent": "PERSONAL_AI_RUNTIME_EMAIL_SECRET",
    "runtime-messaging-agent": "PERSONAL_AI_RUNTIME_MESSAGING_SECRET",
    "runtime-daily-agent": "PERSONAL_AI_RUNTIME_DAILY_SECRET",
    "runtime-knowledge-agent": "PERSONAL_AI_RUNTIME_KNOWLEDGE_SECRET",
    "runtime-voice-agent": "PERSONAL_AI_RUNTIME_VOICE_SECRET",
    "runtime-executor": "PERSONAL_AI_EXECUTOR_SECRET",
}


def _strip_val(raw: str | None) -> str:
    if raw is None:
        return ""
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
        val = val[1:-1].strip()
    return val


def read_env_map(path: Path) -> dict[str, str]:
    """Read active KEY=VALUE pairs from a .env file without expanding secrets."""
    result: dict[str, str] = {}
    if not path.is_file():
        return result
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        clean_k = k.strip()
        if clean_k:
            result[clean_k] = _strip_val(v)
    return result


def upsert_env_values(path: Path, updates: dict[str, str]) -> None:
    """Update or append KEY=VALUE entries in an existing .env file while preserving comments."""
    if not updates:
        return
    existing_lines = (
        path.read_text(encoding="utf-8", errors="replace").splitlines()
        if path.is_file()
        else []
    )
    remaining = dict(updates)
    new_lines: list[str] = []
    for raw_line in existing_lines:
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in remaining:
                new_lines.append(f"{key}={remaining.pop(key)}")
                continue
        new_lines.append(raw_line)
    for key, val in remaining.items():
        new_lines.append(f"{key}={val}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def _fingerprint(secret: str | None) -> str | None:
    if not secret:
        return None
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]


def _parse_json_obj(raw: str | None) -> dict[str, str]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return {}
        return {
            str(k).strip(): str(v).strip()
            for k, v in parsed.items()
            if str(k).strip() and str(v).strip()
        }
    except Exception:
        return {}


def provision_missing_local_credentials(
    *,
    personal_ai_dir: Path,
    sentinelagent_dir: Path,
    ensure_live_mode: bool = True,
) -> dict[str, Any]:
    """Safely populate only missing integration credentials while preserving existing keys."""
    pai_env_path = personal_ai_dir / ".env"
    sa_env_path = sentinelagent_dir / ".env"
    pai_env = read_env_map(pai_env_path)
    sa_env = read_env_map(sa_env_path)

    pai_updates: dict[str, str] = {}
    sa_updates: dict[str, str] = {}

    # 1. Layer A: Reader/Admin bearer tokens (preserve existing matching token!)
    sa_api_tok = sa_env.get("SENTINEL_API_TOKEN", "")
    pai_api_tok = pai_env.get("PERSONAL_AI_SENTINEL_API_TOKEN", "")
    if sa_api_tok and not pai_api_tok:
        pai_updates["PERSONAL_AI_SENTINEL_API_TOKEN"] = sa_api_tok
    elif pai_api_tok and not sa_api_tok:
        sa_updates["SENTINEL_API_TOKEN"] = pai_api_tok
    elif not sa_api_tok and not pai_api_tok:
        gen_tok = secrets.token_hex(32)
        sa_updates["SENTINEL_API_TOKEN"] = gen_tok
        pai_updates["PERSONAL_AI_SENTINEL_API_TOKEN"] = gen_tok

    if not sa_env.get("SENTINEL_ADMIN_TOKEN"):
        sa_updates["SENTINEL_ADMIN_TOKEN"] = secrets.token_hex(32)
    if not sa_env.get("SENTINEL_INTERACTION_ENCRYPTION_KEY"):
        sa_updates["SENTINEL_INTERACTION_ENCRYPTION_KEY"] = secrets.token_hex(32)
    if not pai_env.get("PERSONAL_AI_OPERATOR_TOKEN"):
        pai_updates["PERSONAL_AI_OPERATOR_TOKEN"] = secrets.token_urlsafe(24)
    if not pai_env.get("PERSONAL_AI_SESSION_SECRET"):
        pai_updates["PERSONAL_AI_SESSION_SECRET"] = secrets.token_urlsafe(32)

    if ensure_live_mode:
        if sa_env.get("SENTINEL_REQUIRE_AUTH", "").lower() != "true":
            sa_updates["SENTINEL_REQUIRE_AUTH"] = "true"
        if pai_env.get("PERSONAL_AI_SECURITY_MODE", "").lower() != "http":
            pai_updates["PERSONAL_AI_SECURITY_MODE"] = "http"
        if pai_env.get("PERSONAL_AI_SECURITY_FAIL_CLOSED", "").lower() != "true":
            pai_updates["PERSONAL_AI_SECURITY_FAIL_CLOSED"] = "true"

    # 2. Layer B: Per-runtime HMAC secrets synchronized across both .env files
    sa_rt = _parse_json_obj(sa_env.get("SENTINEL_RUNTIME_SECRETS_JSON"))
    pai_rt = _parse_json_obj(pai_env.get("PERSONAL_AI_SENTINEL_RUNTIME_SECRETS_JSON"))
    for rt_id, env_k in _INDIVIDUAL_RUNTIME_ENV_KEYS.items():
        if env_k in pai_env and rt_id not in pai_rt:
            pai_rt[rt_id] = pai_env[env_k]

    rt_changed = False
    for rt_id in REQUIRED_RUNTIME_IDS:
        sa_val = sa_rt.get(rt_id, "")
        pai_val = pai_rt.get(rt_id, "")
        if len(sa_val) >= 16 and len(pai_val) >= 16:
            continue
        if len(sa_val) >= 16 and not pai_val:
            pai_rt[rt_id] = sa_val
            rt_changed = True
        elif len(pai_val) >= 16 and not sa_val:
            sa_rt[rt_id] = pai_val
            rt_changed = True
        else:
            new_sec = secrets.token_hex(24)
            sa_rt[rt_id] = new_sec
            pai_rt[rt_id] = new_sec
            rt_changed = True

    if rt_changed or not sa_env.get("SENTINEL_RUNTIME_SECRETS_JSON"):
        sa_updates["SENTINEL_RUNTIME_SECRETS_JSON"] = json.dumps(sa_rt, separators=(",", ":"))
    if rt_changed or not pai_env.get("PERSONAL_AI_SENTINEL_RUNTIME_SECRETS_JSON"):
        pai_updates["PERSONAL_AI_SENTINEL_RUNTIME_SECRETS_JSON"] = json.dumps(
            pai_rt, separators=(",", ":")
        )

    # 3. Layer C: Ed25519 Operator Signing Key public key synced into SentinelAgent .env
    key_id = pai_env.get("PERSONAL_AI_OPERATOR_KEY_ID", "operator-key-1") or "operator-key-1"
    key_path_raw = pai_env.get("PERSONAL_AI_OPERATOR_SIGNING_KEY_PATH", "data/operator_ed25519.key")
    settings_stub = Settings(
        base_dir=personal_ai_dir,
        operator_key_id=key_id,
        operator_signing_key_path=Path(key_path_raw),
        operator_private_key_b64=pai_env.get("PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64") or None,
        operator_private_key_pem=pai_env.get("PERSONAL_AI_OPERATOR_PRIVATE_KEY_PEM") or None,
    )
    signer = load_or_create_operator_signer(settings_stub)
    pub_map = signer.public_key_mapping()
    sa_opk = _parse_json_obj(sa_env.get("SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"))
    if sa_opk.get(signer.key_id) != pub_map[signer.key_id]:
        sa_opk[signer.key_id] = pub_map[signer.key_id]
        sa_updates["SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"] = json.dumps(
            sa_opk, separators=(",", ":")
        )

    if sa_updates:
        upsert_env_values(sa_env_path, sa_updates)
    if pai_updates:
        upsert_env_values(pai_env_path, pai_updates)

    return {
        "sentinelagent_updated_keys": sorted(sa_updates.keys()),
        "personal_ai_updated_keys": sorted(pai_updates.keys()),
    }


def validate_local_integration(
    *,
    personal_ai_dir: Path,
    sentinelagent_dir: Path,
) -> dict[str, Any]:
    """Validate Layer A/B/C/Telegram local configuration without printing any secret value."""
    pai_env_path = personal_ai_dir / ".env"
    sa_env_path = sentinelagent_dir / ".env"
    pai_env = read_env_map(pai_env_path)
    sa_env = read_env_map(sa_env_path)
    issues: list[str] = []

    if not sa_env_path.is_file():
        issues.append(f"Missing SentinelAgent .env file at {sa_env_path}")
    if not pai_env_path.is_file():
        issues.append(f"Missing Personal AI .env file at {pai_env_path}")

    # Layer A: Bearer API tokens
    sa_api_tok = sa_env.get("SENTINEL_API_TOKEN", "")
    pai_api_tok = pai_env.get("PERSONAL_AI_SENTINEL_API_TOKEN", "")
    sa_req_auth = sa_env.get("SENTINEL_REQUIRE_AUTH", "").lower() in {"1", "true", "yes"}
    pai_sec_mode = pai_env.get("PERSONAL_AI_SECURITY_MODE", "mock").lower()
    if not sa_api_tok:
        issues.append("SENTINEL_API_TOKEN is missing in sentinelagent/.env")
    if not pai_api_tok:
        issues.append("PERSONAL_AI_SENTINEL_API_TOKEN is missing in sentinel-personal-ai/.env")
    if sa_api_tok and pai_api_tok and sa_api_tok != pai_api_tok:
        issues.append("SENTINEL_API_TOKEN and PERSONAL_AI_SENTINEL_API_TOKEN do not match")
    if not sa_req_auth:
        issues.append("SENTINEL_REQUIRE_AUTH is not 'true' in sentinelagent/.env")
    if pai_sec_mode != "http":
        issues.append(f"PERSONAL_AI_SECURITY_MODE is '{pai_sec_mode}' (expected 'http' for SentinelAgent integration)")

    # Layer B: Runtime caller HMAC secrets
    sa_rt = _parse_json_obj(sa_env.get("SENTINEL_RUNTIME_SECRETS_JSON"))
    pai_rt = _parse_json_obj(pai_env.get("PERSONAL_AI_SENTINEL_RUNTIME_SECRETS_JSON"))
    for rt_id, env_k in _INDIVIDUAL_RUNTIME_ENV_KEYS.items():
        if env_k in pai_env:
            pai_rt[rt_id] = pai_env[env_k]

    missing_sa_rt = [r for r in REQUIRED_RUNTIME_IDS if len(sa_rt.get(r, "")) < 16]
    missing_pai_rt = [r for r in REQUIRED_RUNTIME_IDS if len(pai_rt.get(r, "")) < 16]
    mismatched_rt = [
        r for r in REQUIRED_RUNTIME_IDS
        if sa_rt.get(r) and pai_rt.get(r) and sa_rt.get(r) != pai_rt.get(r)
    ]
    if missing_sa_rt:
        issues.append(f"Missing/short SentinelAgent runtime HMAC secrets for: {missing_sa_rt}")
    if missing_pai_rt:
        issues.append(f"Missing/short Personal AI runtime HMAC secrets for: {missing_pai_rt}")
    if mismatched_rt:
        issues.append(f"Mismatched runtime HMAC secrets between repos for: {mismatched_rt}")

    # Layer C: Ed25519 operator approval keys
    sa_opk = _parse_json_obj(sa_env.get("SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"))
    key_id = pai_env.get("PERSONAL_AI_OPERATOR_KEY_ID", "operator-key-1") or "operator-key-1"
    key_path_raw = pai_env.get("PERSONAL_AI_OPERATOR_SIGNING_KEY_PATH", "data/operator_ed25519.key")
    key_path = Path(key_path_raw) if Path(key_path_raw).is_absolute() else (personal_ai_dir / key_path_raw)
    ed25519_match = False
    if key_id not in sa_opk:
        issues.append(f"SENTINEL_OPERATOR_PUBLIC_KEYS_JSON missing key_id '{key_id}'")
    elif pai_env.get("PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64") or pai_env.get("PERSONAL_AI_OPERATOR_PRIVATE_KEY_PEM") or key_path.is_file():
        try:
            signer = load_or_create_operator_signer(
                Settings(
                    base_dir=personal_ai_dir,
                    operator_key_id=key_id,
                    operator_signing_key_path=key_path,
                    operator_private_key_b64=pai_env.get("PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64") or None,
                    operator_private_key_pem=pai_env.get("PERSONAL_AI_OPERATOR_PRIVATE_KEY_PEM") or None,
                )
            )
            ed25519_match = sa_opk.get(key_id) == signer.public_key_b64
            if not ed25519_match:
                issues.append(f"Ed25519 public key mismatch for '{key_id}' between repos")
        except Exception as exc:
            issues.append(f"Failed loading Ed25519 operator signer: {type(exc).__name__}")
    else:
        issues.append(f"Missing Ed25519 private signing key at {key_path}")

    # Telegram checks
    tg_enabled = (pai_env.get("TELEGRAM_ENABLED") or pai_env.get("PERSONAL_AI_TELEGRAM_ENABLED") or "").lower() in {"1", "true", "yes"}
    tg_polling = (pai_env.get("TELEGRAM_POLLING_ENABLED") or pai_env.get("PERSONAL_AI_TELEGRAM_POLLING_ENABLED") or "true").lower() in {"1", "true", "yes"}
    tg_token = pai_env.get("TELEGRAM_BOT_TOKEN") or pai_env.get("PERSONAL_AI_TELEGRAM_BOT_TOKEN") or ""
    tg_users = pai_env.get("TELEGRAM_ALLOWED_USER_IDS") or pai_env.get("PERSONAL_AI_TELEGRAM_ALLOWED_USER_IDS") or ""
    if tg_enabled:
        if not tg_token or ":" not in tg_token:
            issues.append("TELEGRAM_ENABLED=true requires a valid TELEGRAM_BOT_TOKEN")
        if not tg_users:
            issues.append("TELEGRAM_ENABLED=true requires numeric TELEGRAM_ALLOWED_USER_IDS")
        else:
            for part in tg_users.replace(";", ",").split(","):
                if part.strip():
                    try:
                        int(part.strip())
                    except ValueError:
                        issues.append("TELEGRAM_ALLOWED_USER_IDS must contain numeric IDs only")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "layer_a_api_auth": {
            "sentinel_require_auth": sa_req_auth,
            "api_token_sha8": _fingerprint(sa_api_tok),
            "tokens_match": bool(sa_api_tok and sa_api_tok == pai_api_tok),
            "personal_ai_security_mode": pai_sec_mode,
        },
        "layer_b_caller_hmac": {
            "configured_runtimes_count": len(set(sa_rt) & set(pai_rt) & set(REQUIRED_RUNTIME_IDS)),
            "all_matched": not (missing_sa_rt or missing_pai_rt or mismatched_rt),
        },
        "layer_c_ed25519": {
            "key_id": key_id,
            "public_key_matched": ed25519_match,
        },
        "telegram": {
            "enabled": tg_enabled,
            "polling_enabled": tg_polling,
            "bot_token_configured": bool(tg_token),
            "allowed_user_ids_configured": bool(tg_users),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate/provision local Sentinel integration config.")
    parser.add_argument(
        "--personal-ai-dir",
        type=Path,
        default=Path.cwd(),
        help="Path to sentinel-personal-ai repository root",
    )
    parser.add_argument(
        "--sentinel-dir",
        type=Path,
        default=Path(__file__).resolve().parents[4] / "sentinelagent",
        help="Path to sibling sentinelagent repository root",
    )
    parser.add_argument(
        "--provision-missing",
        action="store_true",
        help="Populate missing runtime HMAC/Ed25519/token values without overwriting existing tokens",
    )
    parser.add_argument(
        "--ensure-live-mode",
        action="store_true",
        help="Ensure SENTINEL_REQUIRE_AUTH=true and PERSONAL_AI_SECURITY_MODE=http in .env files",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Exit non-zero if validation fails",
    )
    args = parser.parse_args(argv)

    pai_dir = args.personal_ai_dir.resolve()
    sa_dir = args.sentinel_dir.resolve()
    prov_res = None
    if args.provision_missing:
        prov_res = provision_missing_local_credentials(
            personal_ai_dir=pai_dir,
            sentinelagent_dir=sa_dir,
            ensure_live_mode=args.ensure_live_mode,
        )
    report = validate_local_integration(personal_ai_dir=pai_dir, sentinelagent_dir=sa_dir)
    if prov_res is not None:
        report["provisioned"] = prov_res
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.validate and not report["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

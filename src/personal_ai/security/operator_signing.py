"""Operator Ed25519 signing for SentinelAgent Service Contract v1 approval binding."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from personal_ai.config.settings import Settings
from personal_ai.schemas.security import canonical_json_bytes


def _load_private_key_from_text(raw: str) -> Ed25519PrivateKey:
    text = raw.strip()
    if text.startswith("-----BEGIN PRIVATE KEY-----"):
        loaded = load_pem_private_key(text.encode("utf-8"), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise TypeError("Configured operator PEM key is not an Ed25519 private key")
        return loaded
    if len(text) == 64:
        try:
            raw_hex = bytes.fromhex(text)
            if len(raw_hex) == 32:
                return Ed25519PrivateKey.from_private_bytes(raw_hex)
        except ValueError:
            pass
    raw_b64 = base64.b64decode(text, validate=True)
    if len(raw_b64) != 32:
        raise ValueError("Ed25519 private key base64 seed must decode to 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw_b64)


class OperatorApprovalSigner:
    """Signs operator approval payloads with an Ed25519 private key never stored in SQLite."""

    def __init__(self, private_key: Ed25519PrivateKey, *, key_id: str = "operator-key-1") -> None:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be an Ed25519PrivateKey")
        if not key_id or not key_id.strip():
            raise ValueError("key_id must be a non-empty string")
        self._private_key = private_key
        self.key_id = key_id.strip()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    @property
    def public_key_b64(self) -> str:
        raw = self.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return base64.b64encode(raw).decode("ascii")

    def public_key_mapping(self) -> dict[str, str]:
        return {self.key_id: self.public_key_b64}

    def export_private_key_b64(self) -> str:
        raw = self._private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return base64.b64encode(raw).decode("ascii")

    def sign_approval(
        self,
        *,
        approval_id: str,
        task_id: str,
        step_id: str,
        trace_id: str,
        runtime_id: str,
        executor_id: str,
        tool_id: str,
        operation: str,
        argument_digest: str,
        workspace: str | None = None,
        destination: str | None = None,
        approved_by: str = "operator",
        issued_at: str,
        expires_at: str,
    ) -> dict[str, Any]:
        """Produce canonical Ed25519 OperatorApprovalProof matching SentinelAgent verifier."""
        body: dict[str, Any] = {
            "schema_version": "1.0",
            "key_id": self.key_id,
            "approval_id": approval_id,
            "task_id": task_id,
            "step_id": step_id,
            "trace_id": trace_id,
            "runtime_id": runtime_id,
            "executor_id": executor_id,
            "tool_id": tool_id,
            "operation": operation,
            "argument_digest": argument_digest,
            "workspace": workspace or "",
            "destination": destination or "",
            "approved_by": approved_by,
            "issued_at": issued_at,
            "expires_at": expires_at,
        }
        sig = base64.b64encode(self._private_key.sign(canonical_json_bytes(body))).decode("ascii")
        return {**body, "signature": sig}


def load_or_create_operator_signer(settings: Settings) -> OperatorApprovalSigner:
    """Resolve operator Ed25519 signing key from env or protected dev key path without hardcoding."""
    key_id = settings.operator_key_id
    if settings.operator_private_key_pem:
        priv = _load_private_key_from_text(settings.operator_private_key_pem)
        return OperatorApprovalSigner(priv, key_id=key_id)
    if settings.operator_private_key_b64:
        priv = _load_private_key_from_text(settings.operator_private_key_b64)
        return OperatorApprovalSigner(priv, key_id=key_id)

    key_path: Path = settings.resolved_operator_signing_key_path()
    if key_path.exists():
        priv = _load_private_key_from_text(key_path.read_text(encoding="utf-8"))
        signer = OperatorApprovalSigner(priv, key_id=key_id)
        _write_public_key_sidecar(key_path, signer)
        return signer

    if settings.environment == "production":
        raise RuntimeError(
            "Operator Ed25519 signing key is required in production "
            "(set PERSONAL_AI_OPERATOR_PRIVATE_KEY_B64 / _PEM or provision PERSONAL_AI_OPERATOR_SIGNING_KEY_PATH)."
        )

    # Local dev / test provisioning under gitignored data/ path
    priv = Ed25519PrivateKey.generate()
    signer = OperatorApprovalSigner(priv, key_id=key_id)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(signer.export_private_key_b64(), encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    _write_public_key_sidecar(key_path, signer)
    return signer


def _write_public_key_sidecar(key_path: Path, signer: OperatorApprovalSigner) -> None:
    pub_path = key_path.with_suffix(".pub.json")
    try:
        pub_path.write_text(
            json.dumps(signer.public_key_mapping(), indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass

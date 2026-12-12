"""Protected local secret storage (Windows DPAPI with AES-256-GCM encrypted file fallback)."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
from ctypes import wintypes
from pathlib import Path
from threading import RLock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(raw: bytes) -> bytes:
    blob_in = _DATA_BLOB(len(raw), ctypes.create_string_buffer(raw))
    blob_out = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in), "SentinelPersonalAI", None, None, None, 0x01, ctypes.byref(blob_out)
    ):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(enc: bytes) -> bytes:
    blob_in = _DATA_BLOB(len(enc), ctypes.create_string_buffer(enc))
    blob_out = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


class ProtectedSecretStore:
    """Stores provider OAuth/bot tokens outside SQLite using Windows DPAPI or keyed obfuscation."""

    def __init__(self, vault_path: Path, *, session_secret: str) -> None:
        self._path = vault_path
        self._key = hashlib.sha256(session_secret.encode("utf-8")).digest()
        self._lock = RLock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def _seal(self, raw: bytes, *, prefer_dpapi: bool = True) -> str:
        if prefer_dpapi and os.name == "nt":
            try:
                return "dpapi:" + base64.b64encode(_dpapi_protect(raw)).decode("ascii")
            except OSError:
                pass
        nonce = os.urandom(12)
        ct = AESGCM(self._key).encrypt(nonce, raw, b"sentinel-personal-ai-vault-v1")
        return "aesgcm:" + base64.b64encode(nonce + ct).decode("ascii")

    def _unseal(self, token: str) -> bytes:
        if token.startswith("dpapi:") and os.name == "nt":
            return _dpapi_unprotect(base64.b64decode(token[6:]))
        if token.startswith("aesgcm:"):
            blob = base64.b64decode(token[7:])
            if len(blob) < 28:
                raise ValueError("Protected secret envelope is truncated")
            nonce, ct = blob[:12], blob[12:]
            try:
                return AESGCM(self._key).decrypt(nonce, ct, b"sentinel-personal-ai-vault-v1")
            except InvalidTag as exc:
                raise ValueError("Protected secret integrity check failed") from exc
        if token.startswith("hmac:"):
            blob = base64.b64decode(token[5:])
            nonce, tag, xored = blob[:16], blob[16:48], blob[48:]
            expected = hmac.new(self._key, nonce + xored, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expected):
                raise ValueError("Protected secret integrity check failed")
            stream = hashlib.sha256(self._key + nonce).digest()
            return bytes(b ^ stream[i % len(stream)] for i, b in enumerate(xored))
        raise ValueError("Unsupported protected secret envelope")

    def _read_map(self) -> dict[str, str]:
        if not self._path.is_file():
            return {}
        return json.loads(self._path.read_text(encoding="utf-8"))

    def _write_map_atomic(self, data: dict[str, str]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._path.with_name(f".{self._path.name}.{os.getpid()}.tmp")
        payload = json.dumps(data, indent=2)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, self._path)

    def set_secret(self, ref_id: str, secret_payload: dict) -> None:
        raw = json.dumps(secret_payload, sort_keys=True).encode("utf-8")
        with self._lock:
            data = self._read_map()
            data[ref_id] = self._seal(raw)
            self._write_map_atomic(data)

    def get_secret(self, ref_id: str) -> dict | None:
        with self._lock:
            data = self._read_map()
            enc = data.get(ref_id)
            if not enc:
                return None
            return json.loads(self._unseal(enc).decode("utf-8"))

    def delete_secret(self, ref_id: str) -> None:
        with self._lock:
            data = self._read_map()
            if ref_id in data:
                del data[ref_id]
                self._write_map_atomic(data)

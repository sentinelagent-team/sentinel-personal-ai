"""Email provider abstractions: Gmail OAuth, Microsoft Graph OAuth, and local Mock inbox."""

from __future__ import annotations

import base64
import binascii
import json
import mimetypes
import os
import time
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from threading import RLock
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

import httpx

from personal_ai.config.settings import Settings
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.integrations.computer.executor import validate_workspace_path
from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorNotFoundError,
    ConnectorPermissionError,
    ConnectorRateLimitError,
    ConnectorResponseError,
    ConnectorTransientError,
    parse_json_object,
    parse_retry_after,
    scrub_secret_text,
)
from personal_ai.schemas.security import utc_now_iso
from personal_ai.security.secret_store import ProtectedSecretStore


def _assert_no_crlf(value: str, field: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid control/newline characters in email {field}")
    return value


def _atomic_write_attachment(
    root: Path,
    dest: Path,
    content_bytes: bytes,
    allowed_workspaces: tuple[Path, ...],
) -> dict[str, Any]:
    """Re-verify workspace boundary, write via sibling temp file, and atomically swap."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    _, verified_dest = validate_workspace_path(str(dest), allowed_workspaces or (root,))
    tmp_dest = verified_dest.with_name(f".{verified_dest.name}.{os.getpid()}.tmp")
    try:
        with open(tmp_dest, "wb") as fh:
            fh.write(content_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_dest, verified_dest)
    except Exception:
        if tmp_dest.exists():
            tmp_dest.unlink()
        raise
    return {
        "saved": True,
        "path": str(verified_dest),
        "relative_path": str(verified_dest.relative_to(root)),
        "bytes": len(content_bytes),
    }


def _b64url_decode_padded(raw: str) -> bytes:
    cleaned = raw.strip().replace("-", "+").replace("_", "/")
    pad_len = (-len(cleaned)) % 4
    try:
        return base64.b64decode(cleaned + ("=" * pad_len), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConnectorResponseError(f"Malformed base64 payload: {exc}") from exc


def _b64_decode_standard(raw: str) -> bytes:
    cleaned = raw.strip()
    pad_len = (-len(cleaned)) % 4
    try:
        return base64.b64decode(cleaned + ("=" * pad_len), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConnectorResponseError(f"Malformed base64 payload: {exc}") from exc


def _categorize_email(subject: str, body: str, sender: str) -> tuple[str, bool]:
    text = f"{subject} {body}".lower()
    if any(k in text for k in ("urgent", "deadline", "invoice", "security", "professor")):
        important = True
    else:
        important = False
    if any(k in text for k in ("invoice", "payment", "receipt", "bank")):
        cat = "finance"
    elif any(k in text for k in ("thesis", "assignment", "professor", "research", "project")):
        cat = "academic"
    elif any(k in text for k in ("security", "alert", "verification", "urgent")):
        cat = "priority"
    elif "unsubscribe" in text or "newsletter" in text:
        cat = "newsletter"
    else:
        cat = "general"
    return cat, important


class EmailProvider(ABC):
    """Unified provider interface for Gmail, Microsoft Graph, and Mock inbox."""

    provider_name: str = "abstract"

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Return safe connection & OAuth configuration state (never exposes tokens)."""

    @abstractmethod
    def list_messages(self, *, limit: int = 20, label: str | None = None) -> list[dict[str, Any]]:
        """List recent messages."""

    @abstractmethod
    def search_messages(
        self,
        *,
        query: str = "",
        sender: str = "",
        subject: str = "",
        date_from: str = "",
        unread_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Filter and search messages."""

    @abstractmethod
    def create_draft(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        reply_to_id: str | None = None,
    ) -> dict[str, Any]:
        """Create an unsent draft."""

    @abstractmethod
    def update_draft(
        self,
        draft_id: str,
        *,
        to: list[str] | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        """Modify an unsent draft."""

    @abstractmethod
    def send_draft(self, draft_id: str) -> dict[str, Any]:
        """Send an approved draft and return provider receipt."""

    @abstractmethod
    def manage_label(self, message_id: str, *, add_label: str | None = None, remove_label: str | None = None) -> dict[str, Any]:
        """Add or remove a label/folder on a message."""

    @abstractmethod
    def download_attachment(
        self,
        message_id: str,
        attachment_name: str,
        *,
        destination_rel: str,
        allowed_workspaces: tuple[Path, ...],
    ) -> dict[str, Any]:
        """Save permitted attachment safely inside an authorized workspace."""


class MockEmailProvider(EmailProvider):
    """SQLite-persisted local mock email inbox and draft box for safe development/testing."""

    provider_name = "mock"

    def __init__(self, store: SQLiteStore, *, account_label: str = "mock-user@local.test") -> None:
        self._store = store
        self._conn = store.connection
        self._lock = store.lock
        self._account_label = account_label
        self._connection_id = "email-mock-local"
        self._ensure_seeded()

    def _ensure_seeded(self) -> None:
        with self._lock:
            self._store.upsert_provider_connection(
                connection_id=self._connection_id,
                provider_type="mock",
                agent_id="email-agent",
                account_label=self._account_label,
                status="mock_ready",
                authenticated=True,
                scopes=["mock.read", "mock.compose"],
                metadata={"mode": "mock", "live_oauth": False},
                connected_at=utc_now_iso(),
            )
            count = self._conn.execute(
                "SELECT COUNT(*) FROM email_messages WHERE connection_id = ?",
                (self._connection_id,),
            ).fetchone()[0]
            if count == 0:
                now = datetime.now(timezone.utc)
                samples = [
                    (
                        "msg-demo-1",
                        "thread-1",
                        "professor@university.example",
                        [self._account_label],
                        "Project progress report due Friday",
                        "Please share your architecture report draft before Friday 5 PM.",
                        "Hello, please prepare and send your latest Sentinel project architecture report before Friday 5 PM. Best regards, Prof. Rao",
                        ["INBOX", "ACADEMIC"],
                        [{"name": "rubric.txt", "content": "Report Rubric: include security architecture, agents, and test verification."}],
                        (now - timedelta(hours=3)).isoformat(),
                        1,
                        1,
                        1,
                    ),
                    (
                        "msg-demo-2",
                        "thread-2",
                        "billing@cloud.example",
                        [self._account_label],
                        "Monthly usage invoice #INV-402",
                        "Your free-tier usage summary is €0.00.",
                        "Your monthly invoice total is $0.00. No payment required.",
                        ["INBOX", "FINANCE"],
                        [],
                        (now - timedelta(days=1)).isoformat(),
                        0,
                        0,
                        0,
                    ),
                ]
                with self._conn:
                    for mid, tid, sender, recips, subj, snip, body, labels, atts, rcv, unread, imp, need_rep in samples:
                        cat, _ = _categorize_email(subj, body, sender)
                        self._conn.execute(
                            """
                            INSERT INTO email_messages (
                                id, connection_id, external_id, thread_id, sender, recipients_json,
                                subject, snippet, body_text, category, labels_json, attachments_json,
                                received_at, is_unread, is_important, needs_reply
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                mid,
                                self._connection_id,
                                mid,
                                tid,
                                sender,
                                json.dumps(recips),
                                subj,
                                snip,
                                body,
                                cat,
                                json.dumps(labels),
                                json.dumps(atts),
                                rcv,
                                unread,
                                imp,
                                need_rep,
                            ),
                        )

    def status(self) -> dict[str, Any]:
        return {
            "provider": self.provider_name,
            "mode": "mock",
            "connected": True,
            "authenticated": False,
            "mock_active": True,
            "account": self._account_label,
            "note": "Mock inbox active. Configure Gmail or Microsoft OAuth credentials for live email.",
        }

    def _row_to_msg(self, row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "connection_id": row["connection_id"],
            "thread_id": row["thread_id"],
            "sender": row["sender"],
            "recipients": json.loads(row["recipients_json"]),
            "subject": row["subject"],
            "snippet": row["snippet"],
            "body_text": row["body_text"],
            "category": row["category"],
            "labels": json.loads(row["labels_json"]),
            "attachments": [
                {"name": a["name"], "size_bytes": len(str(a.get("content", "")).encode("utf-8"))}
                for a in json.loads(row["attachments_json"])
            ],
            "received_at": row["received_at"],
            "is_unread": bool(row["is_unread"]),
            "is_important": bool(row["is_important"]),
            "needs_reply": bool(row["needs_reply"]),
        }

    def list_messages(self, *, limit: int = 20, label: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM email_messages WHERE connection_id = ? ORDER BY received_at DESC LIMIT ?",
                (self._connection_id, limit),
            ).fetchall()
        msgs = [self._row_to_msg(r) for r in rows]
        if label:
            msgs = [m for m in msgs if label.upper() in [lb.upper() for lb in m["labels"]]]
        return msgs

    def search_messages(
        self,
        *,
        query: str = "",
        sender: str = "",
        subject: str = "",
        date_from: str = "",
        unread_only: bool = False,
    ) -> list[dict[str, Any]]:
        all_msgs = self.list_messages(limit=200)
        q = query.strip().lower()
        s = sender.strip().lower()
        subj = subject.strip().lower()
        out = []
        for m in all_msgs:
            if unread_only and not m["is_unread"]:
                continue
            if s and s not in m["sender"].lower():
                continue
            if subj and subj not in m["subject"].lower():
                continue
            if date_from and m["received_at"] < date_from:
                continue
            if q and q not in f"{m['sender']} {m['subject']} {m['body_text']}".lower():
                continue
            out.append(m)
        return out

    def list_drafts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM email_drafts ORDER BY updated_at DESC"
            ).fetchall()
        return [
            {
                "id": r["id"],
                "connection_id": r["connection_id"],
                "to": json.loads(r["to_json"]),
                "cc": json.loads(r["cc_json"]),
                "subject": r["subject"],
                "body_text": r["body_text"],
                "attachments": json.loads(r["attachments_json"]),
                "reply_to_id": r["reply_to_id"],
                "status": r["status"],
                "sent_at": r["sent_at"],
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def get_draft(self, draft_id: str) -> dict[str, Any] | None:
        for d in self.list_drafts():
            if d["id"] == draft_id:
                return d
        return None

    def create_draft(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        reply_to_id: str | None = None,
    ) -> dict[str, Any]:
        did = f"draft-{uuid4().hex[:12]}"
        now = utc_now_iso()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO email_drafts (
                    id, connection_id, to_json, cc_json, subject, body_text,
                    attachments_json, reply_to_id, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?)
                """,
                (
                    did,
                    self._connection_id,
                    json.dumps(to),
                    json.dumps(cc or []),
                    subject,
                    body,
                    json.dumps(attachments or []),
                    reply_to_id,
                    now,
                    now,
                ),
            )
        return self.get_draft(did)  # type: ignore[return-value]

    def update_draft(
        self,
        draft_id: str,
        *,
        to: list[str] | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        cur = self.get_draft(draft_id)
        if cur is None:
            raise KeyError(f"Unknown draft '{draft_id}'")
        if cur["status"] == "sent":
            raise ValueError("Cannot edit an already sent draft")
        now = utc_now_iso()
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE email_drafts
                SET to_json = ?, cc_json = ?, subject = ?, body_text = ?, attachments_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    json.dumps(to if to is not None else cur["to"]),
                    json.dumps(cc if cc is not None else cur.get("cc", [])),
                    subject if subject is not None else cur["subject"],
                    body if body is not None else cur["body_text"],
                    json.dumps(attachments if attachments is not None else cur["attachments"]),
                    now,
                    draft_id,
                ),
            )
        return self.get_draft(draft_id)  # type: ignore[return-value]

    def send_draft(self, draft_id: str) -> dict[str, Any]:
        cur = self.get_draft(draft_id)
        if cur is None:
            raise KeyError(f"Unknown draft '{draft_id}'")
        if cur["status"] == "sent":
            return {"sent": True, "idempotent": True, "draft": cur, "external_id": cur["id"]}
        now = utc_now_iso()
        ext_id = f"mock-sent-{uuid4().hex[:10]}"
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE email_drafts
                SET status = 'sent', external_message_id = ?, sent_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (ext_id, now, now, draft_id),
            )
            if cur["reply_to_id"]:
                self._conn.execute(
                    "UPDATE email_messages SET needs_reply = 0, is_unread = 0 WHERE id = ?",
                    (cur["reply_to_id"],),
                )
        return {"sent": True, "mock": True, "external_id": ext_id, "draft": self.get_draft(draft_id)}

    def manage_label(
        self,
        message_id: str,
        *,
        add_label: str | None = None,
        remove_label: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT labels_json FROM email_messages WHERE id = ?", (message_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown email '{message_id}'")
            labels = list(json.loads(row["labels_json"]))
            if add_label and add_label not in labels:
                labels.append(add_label)
            if remove_label and remove_label in labels:
                labels = [lb for lb in labels if lb != remove_label]
            with self._conn:
                self._conn.execute(
                    "UPDATE email_messages SET labels_json = ? WHERE id = ?",
                    (json.dumps(labels), message_id),
                )
        return {"message_id": message_id, "labels": labels}

    def download_attachment(
        self,
        message_id: str,
        attachment_name: str,
        *,
        destination_rel: str,
        allowed_workspaces: tuple[Path, ...],
    ) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT attachments_json FROM email_messages WHERE id = ?", (message_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown email '{message_id}'")
            attachments = json.loads(row["attachments_json"])
        match = next((a for a in attachments if a.get("name") == attachment_name), None)
        if match is None:
            raise FileNotFoundError(f"Attachment '{attachment_name}' not found on {message_id}")
        root, dest = validate_workspace_path(destination_rel, allowed_workspaces)
        content = str(match.get("content", ""))
        return _atomic_write_attachment(root, dest, content.encode("utf-8"), allowed_workspaces)


class _OAuthEmailProvider(EmailProvider):
    """Shared OAuth2 token lifecycle, retry/rate-limit handling, attachment validation, and send guards."""

    _connection_id: str = ""
    _secret_ref: str = ""
    _token_url: str = ""

    def __init__(
        self,
        settings: Settings,
        store: SQLiteStore,
        secret_store: ProtectedSecretStore,
        *,
        base_url: str,
        transport: httpx.BaseTransport | None = None,
        auth_transport: httpx.BaseTransport | None = None,
        allowed_workspaces: tuple[Path, ...] = (),
        max_attachment_bytes: int = 25 * 1024 * 1024,
        max_retry_sleep_sec: float = 0.5,
        max_get_retries: int = 1,
    ) -> None:
        self._settings = settings
        self._store = store
        self._secret_store = secret_store
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)
        self._max_attachment_bytes = max(1024, int(max_attachment_bytes))
        self._max_retry_sleep_sec = max(0.0, float(max_retry_sleep_sec))
        self._max_get_retries = max(0, int(max_get_retries))
        self._token_lock = RLock()
        self._client = httpx.Client(base_url=base_url, timeout=10.0, transport=transport)
        self._auth_client = httpx.Client(timeout=10.0, transport=auth_transport or transport)

    def close(self) -> None:
        self._client.close()
        self._auth_client.close()

    def _oauth_secrets(self) -> tuple[str | None, ...]:
        tokens = self._secret_store.get_secret(self._secret_ref) or {}
        return (
            self._settings.gmail_client_secret,
            self._settings.microsoft_client_secret,
            str(tokens.get("access_token") or ""),
            str(tokens.get("refresh_token") or ""),
        )

    def _scrub(self, text: str) -> str:
        return scrub_secret_text(text, self._oauth_secrets())

    @staticmethod
    def _compute_expires_at(token_payload: dict[str, Any]) -> str | None:
        raw_exp = token_payload.get("expires_in")
        if raw_exp is None:
            return None
        try:
            sec = max(1, int(float(raw_exp)))
        except (TypeError, ValueError):
            return None
        return (datetime.now(timezone.utc) + timedelta(seconds=sec)).isoformat()

    def _mark_reauth_required(self, reason: str) -> None:
        conns = self._store.list_provider_connections(agent_id="email-agent")
        existing = next((c for c in conns if c["connection_id"] == self._connection_id), None)
        if existing is not None:
            self._store.upsert_provider_connection(
                connection_id=self._connection_id,
                provider_type=self.provider_name,
                agent_id="email-agent",
                account_label=str(existing.get("account_label") or self.provider_name),
                status="reauth_required",
                authenticated=False,
                scopes=list(existing.get("scopes") or []),
                secret_ref=self._secret_ref,
                metadata={"last_auth_error": self._scrub(reason)},
            )

    def _token_expired(self, tokens: dict[str, Any], *, skew_seconds: float = 60.0) -> bool:
        raw = tokens.get("expires_at")
        if not isinstance(raw, str) or not raw.strip():
            return False
        try:
            exp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return True
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) + timedelta(seconds=skew_seconds) >= exp.astimezone(timezone.utc)

    def _post_token_form(self, form_data: dict[str, Any]) -> dict[str, Any]:
        try:
            resp = self._auth_client.post(self._token_url, data=form_data)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise ConnectorTransientError(
                f"{self.provider_name} OAuth network failure: {self._scrub(str(exc))}"
            ) from exc

        if resp.status_code == 429:
            ra = parse_retry_after(resp)
            raise ConnectorRateLimitError(ra, f"{self.provider_name} OAuth rate limit (retry_after={ra}s)")
        if resp.status_code in (400, 401):
            err_body = ""
            try:
                err_json = resp.json()
                if isinstance(err_json, dict):
                    err_body = str(err_json.get("error_description") or err_json.get("error") or "")
            except Exception:
                err_body = ""
            self._mark_reauth_required(err_body or f"OAuth HTTP {resp.status_code}")
            raise ConnectorAuthenticationError(
                f"{self.provider_name} OAuth authentication rejected (HTTP {resp.status_code})"
                + (f": {self._scrub(err_body)}" if err_body else "")
            )
        if resp.status_code == 403:
            raise ConnectorPermissionError(f"{self.provider_name} OAuth access forbidden (HTTP 403)")
        if resp.status_code >= 500:
            raise ConnectorTransientError(f"{self.provider_name} OAuth server error HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise ConnectorResponseError(f"{self.provider_name} OAuth error HTTP {resp.status_code}")

        tokens = parse_json_object(resp, provider=f"{self.provider_name} OAuth")
        if not isinstance(tokens.get("access_token"), str) or not tokens["access_token"].strip():
            raise ConnectorResponseError(f"{self.provider_name} OAuth response missing access_token")
        return tokens

    def _access_token(self, *, force_refresh: bool = False) -> str:
        with self._token_lock:
            tokens = self._secret_store.get_secret(self._secret_ref)
            if not tokens or not isinstance(tokens.get("access_token"), str) or not tokens["access_token"].strip():
                raise ConnectorAuthenticationError(f"{self.provider_name} OAuth account is not connected")
            if force_refresh or self._token_expired(tokens):
                if tokens.get("refresh_token"):
                    return self.refresh_access_token()  # type: ignore[attr-defined]
                if force_refresh or self._token_expired(tokens, skew_seconds=0.0):
                    self._mark_reauth_required("access_token_expired_without_refresh_token")
                    raise ConnectorAuthenticationError(
                        f"{self.provider_name} access token expired and no refresh_token is stored"
                    )
            return str(tokens["access_token"])

    def _request(
        self,
        method: str,
        path: str,
        *,
        retry_on_transient: bool = True,
        extra_headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        refreshed_once = False
        transient_attempts = 0
        max_transient = self._max_get_retries if retry_on_transient else 0

        while True:
            token = self._access_token(force_refresh=refreshed_once)
            headers = {"Authorization": f"Bearer {token}", **(extra_headers or {})}
            try:
                resp = self._client.request(method, path, headers=headers, **kwargs)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                if transient_attempts < max_transient:
                    transient_attempts += 1
                    time.sleep(min(0.1, 0.02 * transient_attempts))
                    continue
                raise ConnectorTransientError(
                    f"{self.provider_name} network failure: {self._scrub(str(exc))}"
                ) from exc

            if resp.status_code == 401:
                tokens = self._secret_store.get_secret(self._secret_ref) or {}
                if not refreshed_once and tokens.get("refresh_token"):
                    refreshed_once = True
                    continue
                self._mark_reauth_required("unauthorized_401")
                raise ConnectorAuthenticationError(
                    f"{self.provider_name} rejected credentials (HTTP 401); re-authentication required"
                )
            if resp.status_code == 403:
                raise ConnectorPermissionError(
                    f"{self.provider_name} denied access due to missing permissions or scopes (HTTP 403)"
                )
            if resp.status_code == 404:
                raise ConnectorNotFoundError(f"{self.provider_name} resource not found (HTTP 404)")
            if resp.status_code == 429:
                ra = parse_retry_after(resp)
                if retry_on_transient and transient_attempts < max_transient and ra <= self._max_retry_sleep_sec:
                    transient_attempts += 1
                    time.sleep(ra)
                    continue
                raise ConnectorRateLimitError(
                    ra, f"{self.provider_name} rate limit exceeded (retry_after={ra}s)"
                )
            if resp.status_code >= 500:
                if transient_attempts < max_transient:
                    transient_attempts += 1
                    time.sleep(min(0.1, 0.02 * transient_attempts))
                    continue
                raise ConnectorTransientError(
                    f"{self.provider_name} server error HTTP {resp.status_code}"
                )
            if resp.status_code >= 400:
                raise ConnectorResponseError(
                    f"{self.provider_name} API error HTTP {resp.status_code}"
                )
            return resp

    def _resolve_attachment_files(self, attachments: list[str] | None) -> list[tuple[str, bytes, str]]:
        files: list[tuple[str, bytes, str]] = []
        if not attachments:
            return files
        if not self._allowed_workspaces:
            raise ValueError("Authorized workspace roots required to attach files")
        for raw_path in attachments:
            _, path = validate_workspace_path(str(raw_path), self._allowed_workspaces)
            if not path.is_file():
                raise FileNotFoundError(f"Draft attachment '{raw_path}' does not exist")
            raw_bytes = path.read_bytes()
            if len(raw_bytes) > self._max_attachment_bytes:
                raise ValueError(f"Attachment '{path.name}' exceeds size limit ({self._max_attachment_bytes} bytes)")
            mime, _ = mimetypes.guess_type(path.name)
            files.append((path.name, raw_bytes, mime or "application/octet-stream"))
        return files

    def _sent_draft_key(self, draft_id: str) -> str:
        return f"{self._connection_id}:{draft_id}"

    def _get_sent_draft_receipt(self, draft_id: str) -> dict[str, Any] | None:
        key = self._sent_draft_key(draft_id)
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM email_drafts WHERE id = ? AND connection_id = ? AND status = 'sent'",
                (key, self._connection_id),
            ).fetchone()
        return dict(row) if row else None

    def _record_sent_draft_receipt(self, draft_id: str, *, external_id: str) -> None:
        key = self._sent_draft_key(draft_id)
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO email_drafts (
                    id, connection_id, to_json, cc_json, subject, body_text,
                    attachments_json, reply_to_id, status, external_message_id, sent_at, created_at, updated_at
                ) VALUES (?, ?, '[]', '[]', '', '', '[]', NULL, 'sent', ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = 'sent',
                    external_message_id = excluded.external_message_id,
                    sent_at = excluded.sent_at,
                    updated_at = excluded.updated_at
                """,
                (key, self._connection_id, external_id, now, now, now),
            )


class GmailOAuthProvider(_OAuthEmailProvider):
    """Official Gmail REST + OAuth 2.0 adapter with encrypted token storage and refresh/retry."""

    provider_name = "gmail"
    _connection_id = "email-gmail"
    _secret_ref = "oauth:gmail:default"
    _token_url = "https://oauth2.googleapis.com/token"
    MINIMAL_SCOPES = (
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.compose",
    )

    def __init__(
        self,
        settings: Settings,
        store: SQLiteStore,
        secret_store: ProtectedSecretStore,
        *,
        transport: httpx.BaseTransport | None = None,
        auth_transport: httpx.BaseTransport | None = None,
        allowed_workspaces: tuple[Path, ...] = (),
        max_attachment_bytes: int = 25 * 1024 * 1024,
        max_retry_sleep_sec: float = 0.5,
        max_get_retries: int = 1,
    ) -> None:
        super().__init__(
            settings,
            store,
            secret_store,
            base_url="https://gmail.googleapis.com/gmail/v1",
            transport=transport,
            auth_transport=auth_transport,
            allowed_workspaces=allowed_workspaces,
            max_attachment_bytes=max_attachment_bytes,
            max_retry_sleep_sec=max_retry_sleep_sec,
            max_get_retries=max_get_retries,
        )

    def build_authorization_url(self, *, state: str) -> str:
        if not self._settings.gmail_client_id:
            raise ValueError("PERSONAL_AI_GMAIL_CLIENT_ID is not configured")
        params = urlencode(
            {
                "client_id": self._settings.gmail_client_id,
                "redirect_uri": self._settings.gmail_redirect_uri,
                "response_type": "code",
                "scope": " ".join(self.MINIMAL_SCOPES),
                "access_type": "offline",
                "prompt": "consent",
                "state": state,
            }
        )
        return f"https://accounts.google.com/o/oauth2/v2/auth?{params}"

    def exchange_code(self, code: str, *, account_label: str = "gmail-user") -> dict[str, Any]:
        if not code or not code.strip():
            raise ValueError("Authorization code must be non-empty")
        if not (self._settings.gmail_client_id and self._settings.gmail_client_secret):
            raise ValueError("Gmail OAuth client credentials are not configured")
        tokens = self._post_token_form(
            {
                "code": code.strip(),
                "client_id": self._settings.gmail_client_id,
                "client_secret": self._settings.gmail_client_secret,
                "redirect_uri": self._settings.gmail_redirect_uri,
                "grant_type": "authorization_code",
            }
        )
        exp = self._compute_expires_at(tokens)
        if exp:
            tokens["expires_at"] = exp
        self._secret_store.set_secret(self._secret_ref, tokens)
        self._store.upsert_provider_connection(
            connection_id=self._connection_id,
            provider_type="gmail",
            agent_id="email-agent",
            account_label=account_label,
            status="connected",
            authenticated=True,
            scopes=list(self.MINIMAL_SCOPES),
            secret_ref=self._secret_ref,
            connected_at=utc_now_iso(),
        )
        return {"connected": True, "provider": "gmail", "account": account_label}

    def refresh_access_token(self) -> str:
        with self._token_lock:
            tokens = self._secret_store.get_secret(self._secret_ref)
            if not tokens or not tokens.get("refresh_token"):
                raise ConnectorAuthenticationError("Gmail account is not authenticated or lacks refresh_token")
            if not (self._settings.gmail_client_id and self._settings.gmail_client_secret):
                raise ConnectorAuthenticationError("Gmail OAuth client credentials missing")
            refreshed = self._post_token_form(
                {
                    "refresh_token": tokens["refresh_token"],
                    "client_id": self._settings.gmail_client_id,
                    "client_secret": self._settings.gmail_client_secret,
                    "grant_type": "refresh_token",
                }
            )
            updated = {**tokens, **refreshed}
            exp = self._compute_expires_at(refreshed)
            if exp:
                updated["expires_at"] = exp
            self._secret_store.set_secret(self._secret_ref, updated)
            conns = self._store.list_provider_connections(agent_id="email-agent")
            existing = next((c for c in conns if c["connection_id"] == self._connection_id), None)
            if existing is not None:
                self._store.upsert_provider_connection(
                    connection_id=self._connection_id,
                    provider_type="gmail",
                    agent_id="email-agent",
                    account_label=str(existing.get("account_label") or "gmail-user"),
                    status="connected",
                    authenticated=True,
                    scopes=list(self.MINIMAL_SCOPES),
                    secret_ref=self._secret_ref,
                )
            return str(updated["access_token"])

    def disconnect(self) -> None:
        self._secret_store.delete_secret(self._secret_ref)
        self._store.delete_provider_connection(self._connection_id)

    def status(self) -> dict[str, Any]:
        configured = bool(self._settings.gmail_client_id and self._settings.gmail_client_secret)
        tokens = self._secret_store.get_secret(self._secret_ref)
        has_tokens = bool(tokens and tokens.get("access_token"))
        return {
            "provider": "gmail",
            "mode": "oauth2",
            "configured": configured,
            "connected": has_tokens,
            "authenticated": has_tokens,
            "token_expired": bool(tokens and self._token_expired(tokens, skew_seconds=0.0)),
            "has_refresh_token": bool(tokens and tokens.get("refresh_token")),
            "scopes": list(self.MINIMAL_SCOPES),
            "note": "Connected" if has_tokens else "Not connected (configure Gmail OAuth credentials and sign in).",
        }

    @staticmethod
    def _extract_parts(payload: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        body_chunks: list[str] = []
        attachments: list[dict[str, Any]] = []

        def walk(part: dict[str, Any]) -> None:
            filename = str(part.get("filename") or "").strip()
            body = part.get("body") if isinstance(part.get("body"), dict) else {}
            att_id = body.get("attachmentId")
            data_b64 = body.get("data")
            mime_type = str(part.get("mimeType") or "")
            if filename:
                attachments.append(
                    {
                        "name": filename,
                        "attachment_id": str(att_id) if att_id else None,
                        "inline_data": str(data_b64) if isinstance(data_b64, str) else None,
                        "size_bytes": int(body.get("size") or 0),
                        "mime_type": mime_type,
                    }
                )
            elif mime_type == "text/plain" and isinstance(data_b64, str) and data_b64:
                try:
                    body_chunks.append(_b64url_decode_padded(data_b64).decode("utf-8", errors="replace"))
                except ConnectorResponseError:
                    pass
            elif not body_chunks and not part.get("parts") and isinstance(data_b64, str) and data_b64:
                try:
                    body_chunks.append(_b64url_decode_padded(data_b64).decode("utf-8", errors="replace"))
                except ConnectorResponseError:
                    pass
            subparts = part.get("parts")
            if isinstance(subparts, list):
                for sub in subparts:
                    if isinstance(sub, dict):
                        walk(sub)

        walk(payload)
        return "\n".join(body_chunks), attachments

    def _normalize_message(self, raw: dict[str, Any]) -> dict[str, Any]:
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
        raw_headers = payload.get("headers") if isinstance(payload.get("headers"), list) else []
        header_map = {
            str(h.get("name", "")).lower(): str(h.get("value", ""))
            for h in raw_headers
            if isinstance(h, dict)
        }
        body_text, attachments = self._extract_parts(payload) if payload else ("", [])
        labels = [str(x) for x in raw.get("labelIds", [])] if isinstance(raw.get("labelIds"), list) else []
        sender = header_map.get("from") or str(raw.get("sender") or "")
        subject = header_map.get("subject") or str(raw.get("subject") or "")
        snippet = str(raw.get("snippet") or body_text[:140])
        cat, imp = _categorize_email(subject, body_text or snippet, sender)
        to_raw = header_map.get("to", "")
        recipients = [addr.strip() for addr in to_raw.split(",") if addr.strip()] if to_raw else []
        is_unread = "UNREAD" in [lb.upper() for lb in labels]
        return {
            "id": str(raw["id"]),
            "connection_id": self._connection_id,
            "thread_id": raw.get("threadId"),
            "sender": sender,
            "recipients": recipients,
            "subject": subject,
            "snippet": snippet,
            "body_text": body_text or snippet,
            "category": cat,
            "labels": labels,
            "attachments": [
                {"name": a["name"], "size_bytes": a["size_bytes"], "attachment_id": a["attachment_id"]}
                for a in attachments
            ],
            "received_at": header_map.get("date") or str(raw.get("internalDate") or ""),
            "is_unread": is_unread,
            "is_important": imp or "IMPORTANT" in [lb.upper() for lb in labels],
            "needs_reply": is_unread,
        }

    def _hydrate_stubs(self, raw_items: Any) -> list[dict[str, Any]]:
        if raw_items is None:
            return []
        if not isinstance(raw_items, list):
            raise ConnectorResponseError("Gmail returned malformed messages list")
        out: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict) or not item.get("id"):
                raise ConnectorResponseError("Gmail message entry missing id")
            if "payload" in item or "subject" in item:
                out.append(self._normalize_message(item))
                continue
            try:
                detail_resp = self._request("GET", f"/users/me/messages/{item['id']}", params={"format": "full"})
                detail = parse_json_object(detail_resp, provider="Gmail")
                detail.setdefault("id", item["id"])
                detail.setdefault("threadId", item.get("threadId"))
                out.append(self._normalize_message(detail))
            except ConnectorNotFoundError:
                out.append(self._normalize_message(item))
        return out

    def list_messages(self, *, limit: int = 20, label: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"maxResults": max(1, int(limit))}
        if label:
            params["labelIds"] = label
        resp = self._request("GET", "/users/me/messages", params=params)
        data = parse_json_object(resp, provider="Gmail")
        return self._hydrate_stubs(data.get("messages", []))

    def search_messages(
        self,
        *,
        query: str = "",
        sender: str = "",
        subject: str = "",
        date_from: str = "",
        unread_only: bool = False,
    ) -> list[dict[str, Any]]:
        parts = [query.strip()]
        if sender.strip():
            parts.append(f"from:{sender.strip()}")
        if subject.strip():
            parts.append(f"subject:{subject.strip()}")
        if date_from.strip():
            parts.append(f"after:{date_from.strip()}")
        if unread_only:
            parts.append("is:unread")
        q_str = " ".join(p for p in parts if p).strip()
        params: dict[str, Any] = {"maxResults": 25}
        if q_str:
            params["q"] = q_str
        resp = self._request("GET", "/users/me/messages", params=params)
        data = parse_json_object(resp, provider="Gmail")
        return self._hydrate_stubs(data.get("messages", []))

    def _build_encoded_mime(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        reply_to_id: str | None = None,
    ) -> str:
        msg = EmailMessage()
        clean_to = [_assert_no_crlf(addr.strip(), "to") for addr in to if addr and addr.strip()]
        if not clean_to:
            raise ValueError("At least one valid recipient address is required")
        msg["To"] = ", ".join(clean_to)
        if cc:
            clean_cc = [_assert_no_crlf(addr.strip(), "cc") for addr in cc if addr and addr.strip()]
            if clean_cc:
                msg["Cc"] = ", ".join(clean_cc)
        msg["Subject"] = _assert_no_crlf(subject, "subject")
        if reply_to_id:
            clean_ref = _assert_no_crlf(reply_to_id.strip(), "reply_to_id")
            msg["In-Reply-To"] = clean_ref
            msg["References"] = clean_ref
        msg.set_content(body, subtype="plain", charset="utf-8")

        for filename, raw_bytes, mime_type in self._resolve_attachment_files(attachments):
            maintype, _, subtype = mime_type.partition("/")
            msg.add_attachment(
                raw_bytes,
                maintype=maintype or "application",
                subtype=subtype or "octet-stream",
                filename=filename,
            )
        return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")

    @staticmethod
    def _annotate_gmail_draft(raw: dict[str, Any], *, sent_receipt: dict[str, Any] | None = None) -> dict[str, Any]:
        item = dict(raw)
        msg = item.get("message") if isinstance(item.get("message"), dict) else {}
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        hdrs = payload.get("headers") if isinstance(payload.get("headers"), list) else []
        header_map = {
            str(h.get("name") or "").lower(): str(h.get("value") or "")
            for h in hdrs
            if isinstance(h, dict)
        }
        if "to" not in item and header_map.get("to"):
            item["to"] = [x.strip() for x in header_map["to"].split(",") if x.strip()]
        if "cc" not in item and header_map.get("cc"):
            item["cc"] = [x.strip() for x in header_map["cc"].split(",") if x.strip()]
        if "subject" not in item and header_map.get("subject"):
            item["subject"] = header_map["subject"]
        if sent_receipt is not None:
            item["status"] = "sent"
            item["sent_at"] = sent_receipt.get("sent_at")
            item["external_message_id"] = sent_receipt.get("external_message_id")
        else:
            item.setdefault("status", "draft")
        return item

    def list_drafts(self) -> list[dict[str, Any]]:
        resp = self._request("GET", "/users/me/drafts")
        data = parse_json_object(resp, provider="Gmail")
        drafts = data.get("drafts", [])
        if not isinstance(drafts, list):
            raise ConnectorResponseError("Gmail returned malformed drafts list")
        enriched: list[dict[str, Any]] = []
        for d in drafts:
            if isinstance(d, dict):
                did = str(d.get("id") or "")
                receipt = self._get_sent_draft_receipt(did) if did else None
                enriched.append(self._annotate_gmail_draft(d, sent_receipt=receipt))
        return enriched

    def get_draft(self, draft_id: str) -> dict[str, Any] | None:
        try:
            resp = self._request("GET", f"/users/me/drafts/{draft_id}")
        except ConnectorNotFoundError:
            return None
        data = parse_json_object(resp, provider="Gmail")
        if not data.get("id"):
            return None
        receipt = self._get_sent_draft_receipt(draft_id)
        return self._annotate_gmail_draft(data, sent_receipt=receipt)

    def create_draft(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        reply_to_id: str | None = None,
    ) -> dict[str, Any]:
        encoded = self._build_encoded_mime(
            to=to,
            subject=subject,
            body=body,
            cc=cc,
            attachments=attachments,
            reply_to_id=reply_to_id,
        )
        resp = self._request(
            "POST",
            "/users/me/drafts",
            retry_on_transient=False,
            json={"message": {"raw": encoded}},
        )
        data = parse_json_object(resp, provider="Gmail")
        if not data.get("id"):
            raise ConnectorResponseError("Gmail create_draft response missing draft id")
        annotated = self._annotate_gmail_draft(data)
        annotated.setdefault("to", list(to))
        if cc:
            annotated.setdefault("cc", list(cc))
        annotated.setdefault("subject", subject)
        annotated.setdefault("body_text", body)
        return annotated

    def update_draft(
        self,
        draft_id: str,
        *,
        to: list[str] | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        encoded = self._build_encoded_mime(
            to=to or [],
            subject=subject or "",
            body=body or "",
            cc=cc,
            attachments=attachments,
        )
        resp = self._request(
            "PUT",
            f"/users/me/drafts/{draft_id}",
            retry_on_transient=True,
            json={"message": {"raw": encoded}},
        )
        data = parse_json_object(resp, provider="Gmail")
        annotated = self._annotate_gmail_draft(data)
        if to is not None:
            annotated["to"] = list(to)
        if cc is not None:
            annotated["cc"] = list(cc)
        if subject is not None:
            annotated["subject"] = subject
        if body is not None:
            annotated["body_text"] = body
        return annotated

    def send_draft(self, draft_id: str) -> dict[str, Any]:
        if not draft_id or not draft_id.strip():
            raise ValueError("draft_id is required")
        existing = self._get_sent_draft_receipt(draft_id)
        if existing is not None:
            return {
                "sent": True,
                "idempotent": True,
                "provider": "gmail",
                "draft_id": draft_id,
                "external_id": existing["external_message_id"],
            }
        resp = self._request(
            "POST",
            "/users/me/drafts/send",
            retry_on_transient=False,
            json={"id": draft_id},
        )
        data = parse_json_object(resp, provider="Gmail")
        ext_id = str(data.get("id") or "")
        if not ext_id:
            raise ConnectorResponseError("Gmail send_draft response missing sent message id")
        self._record_sent_draft_receipt(draft_id, external_id=ext_id)
        return {"sent": True, "provider": "gmail", "draft_id": draft_id, "external_id": ext_id, "receipt": data}

    def manage_label(
        self, message_id: str, *, add_label: str | None = None, remove_label: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if add_label:
            body["addLabelIds"] = [add_label]
        if remove_label:
            body["removeLabelIds"] = [remove_label]
        if not body:
            raise ValueError("add_label or remove_label must be provided")
        resp = self._request(
            "POST",
            f"/users/me/messages/{message_id}/modify",
            retry_on_transient=True,
            json=body,
        )
        return parse_json_object(resp, provider="Gmail")

    def download_attachment(
        self,
        message_id: str,
        attachment_name: str,
        *,
        destination_rel: str,
        allowed_workspaces: tuple[Path, ...],
    ) -> dict[str, Any]:
        # Validate destination boundary FIRST before fetching remote content
        root, dest = validate_workspace_path(destination_rel, allowed_workspaces or self._allowed_workspaces)
        msg_resp = self._request("GET", f"/users/me/messages/{message_id}", params={"format": "full"})
        msg_json = parse_json_object(msg_resp, provider="Gmail")
        payload = msg_json.get("payload")
        if not isinstance(payload, dict):
            raise ConnectorResponseError("Gmail message payload missing while fetching attachment")
        _, attachments = self._extract_parts(payload)
        match = next((a for a in attachments if a["name"] == attachment_name), None)
        if match is None:
            raise FileNotFoundError(f"Attachment '{attachment_name}' not found on Gmail message {message_id}")

        raw_b64 = match.get("inline_data")
        if not raw_b64:
            att_id = match.get("attachment_id")
            if not att_id:
                raise ConnectorResponseError(f"Gmail attachment '{attachment_name}' missing attachmentId/data")
            att_resp = self._request("GET", f"/users/me/messages/{message_id}/attachments/{att_id}")
            att_json = parse_json_object(att_resp, provider="Gmail")
            raw_b64 = att_json.get("data")
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise ConnectorResponseError(f"Gmail attachment '{attachment_name}' missing data payload")

        content_bytes = _b64url_decode_padded(raw_b64)
        if len(content_bytes) > self._max_attachment_bytes:
            raise ValueError(f"Attachment '{attachment_name}' exceeds max allowed size ({self._max_attachment_bytes} bytes)")

        return _atomic_write_attachment(
            root, dest, content_bytes, allowed_workspaces or self._allowed_workspaces
        )


class MicrosoftGraphEmailProvider(_OAuthEmailProvider):
    """Official Microsoft Graph Mail + OAuth 2.0 adapter with encrypted token storage and refresh/retry."""

    provider_name = "microsoft"
    _connection_id = "email-microsoft"
    _secret_ref = "oauth:microsoft:default"
    MINIMAL_SCOPES = ("offline_access", "Mail.Read", "Mail.ReadWrite", "Mail.Send")

    def __init__(
        self,
        settings: Settings,
        store: SQLiteStore,
        secret_store: ProtectedSecretStore,
        *,
        transport: httpx.BaseTransport | None = None,
        auth_transport: httpx.BaseTransport | None = None,
        allowed_workspaces: tuple[Path, ...] = (),
        max_attachment_bytes: int = 25 * 1024 * 1024,
        max_retry_sleep_sec: float = 0.5,
        max_get_retries: int = 1,
    ) -> None:
        self._token_url = f"https://login.microsoftonline.com/{settings.microsoft_tenant_id}/oauth2/v2.0/token"
        super().__init__(
            settings,
            store,
            secret_store,
            base_url="https://graph.microsoft.com/v1.0",
            transport=transport,
            auth_transport=auth_transport,
            allowed_workspaces=allowed_workspaces,
            max_attachment_bytes=max_attachment_bytes,
            max_retry_sleep_sec=max_retry_sleep_sec,
            max_get_retries=max_get_retries,
        )

    @property
    def _redirect_uri(self) -> str:
        return self._settings.microsoft_redirect_uri or self._settings.gmail_redirect_uri

    def build_authorization_url(self, *, state: str) -> str:
        if not self._settings.microsoft_client_id:
            raise ValueError("PERSONAL_AI_MICROSOFT_CLIENT_ID is not configured")
        params = urlencode(
            {
                "client_id": self._settings.microsoft_client_id,
                "response_type": "code",
                "redirect_uri": self._redirect_uri,
                "response_mode": "query",
                "scope": " ".join(self.MINIMAL_SCOPES),
                "state": state,
            }
        )
        tenant = self._settings.microsoft_tenant_id
        return f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?{params}"

    def exchange_code(self, code: str, *, account_label: str = "microsoft-user") -> dict[str, Any]:
        if not code or not code.strip():
            raise ValueError("Authorization code must be non-empty")
        if not (self._settings.microsoft_client_id and self._settings.microsoft_client_secret):
            raise ValueError("Microsoft Graph OAuth client credentials are not configured")
        tokens = self._post_token_form(
            {
                "code": code.strip(),
                "client_id": self._settings.microsoft_client_id,
                "client_secret": self._settings.microsoft_client_secret,
                "redirect_uri": self._redirect_uri,
                "grant_type": "authorization_code",
                "scope": " ".join(self.MINIMAL_SCOPES),
            }
        )
        exp = self._compute_expires_at(tokens)
        if exp:
            tokens["expires_at"] = exp
        self._secret_store.set_secret(self._secret_ref, tokens)
        self._store.upsert_provider_connection(
            connection_id=self._connection_id,
            provider_type="microsoft",
            agent_id="email-agent",
            account_label=account_label,
            status="connected",
            authenticated=True,
            scopes=list(self.MINIMAL_SCOPES),
            secret_ref=self._secret_ref,
            connected_at=utc_now_iso(),
        )
        return {"connected": True, "provider": "microsoft", "account": account_label}

    def refresh_access_token(self) -> str:
        with self._token_lock:
            tokens = self._secret_store.get_secret(self._secret_ref)
            if not tokens or not tokens.get("refresh_token"):
                raise ConnectorAuthenticationError(
                    "Microsoft Graph account is not authenticated or lacks refresh_token"
                )
            if not (self._settings.microsoft_client_id and self._settings.microsoft_client_secret):
                raise ConnectorAuthenticationError("Microsoft Graph OAuth client credentials missing")
            refreshed = self._post_token_form(
                {
                    "refresh_token": tokens["refresh_token"],
                    "client_id": self._settings.microsoft_client_id,
                    "client_secret": self._settings.microsoft_client_secret,
                    "grant_type": "refresh_token",
                    "scope": " ".join(self.MINIMAL_SCOPES),
                }
            )
            updated = {**tokens, **refreshed}
            exp = self._compute_expires_at(refreshed)
            if exp:
                updated["expires_at"] = exp
            self._secret_store.set_secret(self._secret_ref, updated)
            conns = self._store.list_provider_connections(agent_id="email-agent")
            existing = next((c for c in conns if c["connection_id"] == self._connection_id), None)
            if existing is not None:
                self._store.upsert_provider_connection(
                    connection_id=self._connection_id,
                    provider_type="microsoft",
                    agent_id="email-agent",
                    account_label=str(existing.get("account_label") or "microsoft-user"),
                    status="connected",
                    authenticated=True,
                    scopes=list(self.MINIMAL_SCOPES),
                    secret_ref=self._secret_ref,
                )
            return str(updated["access_token"])

    def disconnect(self) -> None:
        self._secret_store.delete_secret(self._secret_ref)
        self._store.delete_provider_connection(self._connection_id)

    def status(self) -> dict[str, Any]:
        configured = bool(self._settings.microsoft_client_id and self._settings.microsoft_client_secret)
        tokens = self._secret_store.get_secret(self._secret_ref)
        has_tokens = bool(tokens and tokens.get("access_token"))
        return {
            "provider": "microsoft",
            "mode": "oauth2",
            "configured": configured,
            "connected": has_tokens,
            "authenticated": has_tokens,
            "token_expired": bool(tokens and self._token_expired(tokens, skew_seconds=0.0)),
            "has_refresh_token": bool(tokens and tokens.get("refresh_token")),
            "scopes": list(self.MINIMAL_SCOPES),
            "note": "Connected" if has_tokens else "Not connected (configure Microsoft Graph OAuth credentials).",
        }

    def _normalize_message(self, raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict) or not raw.get("id"):
            raise ConnectorResponseError("Microsoft Graph message entry missing id")
        sender_obj = raw.get("from")
        sender = ""
        if isinstance(sender_obj, dict):
            ea = sender_obj.get("emailAddress")
            if isinstance(ea, dict):
                sender = str(ea.get("address") or ea.get("name") or "")
        recips: list[str] = []
        to_recips = raw.get("toRecipients")
        if isinstance(to_recips, list):
            for r in to_recips:
                if isinstance(r, dict) and isinstance(r.get("emailAddress"), dict):
                    addr = str(r["emailAddress"].get("address") or "").strip()
                    if addr:
                        recips.append(addr)
        body_obj = raw.get("body") if isinstance(raw.get("body"), dict) else {}
        body_text = str(body_obj.get("content") or raw.get("bodyPreview") or "")
        subject = str(raw.get("subject") or "")
        snippet = str(raw.get("bodyPreview") or body_text[:140])
        cat, imp = _categorize_email(subject, body_text or snippet, sender)
        labels = [str(x) for x in raw.get("categories", [])] if isinstance(raw.get("categories"), list) else []
        is_unread = not bool(raw.get("isRead", True))
        return {
            "id": str(raw["id"]),
            "connection_id": self._connection_id,
            "thread_id": raw.get("conversationId"),
            "sender": sender,
            "recipients": recips,
            "subject": subject,
            "snippet": snippet,
            "body_text": body_text,
            "category": cat,
            "labels": labels,
            "attachments": [],
            "has_attachments": bool(raw.get("hasAttachments", False)),
            "received_at": str(raw.get("receivedDateTime") or ""),
            "is_unread": is_unread,
            "is_important": imp or str(raw.get("importance", "")).lower() == "high",
            "needs_reply": is_unread,
        }

    def list_messages(self, *, limit: int = 20, label: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"$top": max(1, int(limit))}
        if label:
            clean_label = _assert_no_crlf(label.replace("'", "''"), "label")
            params["$filter"] = f"categories/any(c:c eq '{clean_label}')"
        resp = self._request("GET", "/me/messages", params=params)
        data = parse_json_object(resp, provider="Microsoft Graph")
        raw_vals = data.get("value", [])
        if not isinstance(raw_vals, list):
            raise ConnectorResponseError("Microsoft Graph returned malformed 'value' messages list")
        return [self._normalize_message(m) for m in raw_vals]

    def search_messages(
        self,
        *,
        query: str = "",
        sender: str = "",
        subject: str = "",
        date_from: str = "",
        unread_only: bool = False,
    ) -> list[dict[str, Any]]:
        raw_q = (query or subject or sender).strip()
        sanitized_q = raw_q.replace('"', " ").replace("\r", " ").replace("\n", " ").strip()
        params: dict[str, Any] = {"$top": 25}
        headers: dict[str, str] = {}
        if sanitized_q:
            params["$search"] = f'"{sanitized_q}"'
            headers["ConsistencyLevel"] = "eventual"
        elif unread_only:
            params["$filter"] = "isRead eq false"
        resp = self._request("GET", "/me/messages", extra_headers=headers, params=params)
        data = parse_json_object(resp, provider="Microsoft Graph")
        raw_vals = data.get("value", [])
        if not isinstance(raw_vals, list):
            raise ConnectorResponseError("Microsoft Graph returned malformed 'value' search list")
        normalized = [self._normalize_message(m) for m in raw_vals]
        if unread_only:
            normalized = [m for m in normalized if m["is_unread"]]
        if sender.strip():
            s_low = sender.strip().lower()
            normalized = [m for m in normalized if s_low in m["sender"].lower()]
        if subject.strip():
            subj_low = subject.strip().lower()
            normalized = [m for m in normalized if subj_low in m["subject"].lower()]
        return normalized

    def list_drafts(self) -> list[dict[str, Any]]:
        resp = self._request("GET", "/me/mailFolders/Drafts/messages")
        data = parse_json_object(resp, provider="Microsoft Graph")
        vals = data.get("value", [])
        if not isinstance(vals, list):
            raise ConnectorResponseError("Microsoft Graph returned malformed drafts list")
        return vals

    def create_draft(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        reply_to_id: str | None = None,
    ) -> dict[str, Any]:
        clean_to = [_assert_no_crlf(addr.strip(), "to") for addr in to if addr and addr.strip()]
        if not clean_to:
            raise ValueError("At least one valid recipient address is required")
        payload: dict[str, Any] = {
            "subject": _assert_no_crlf(subject, "subject"),
            "body": {"contentType": "Text", "content": body},
            "toRecipients": [{"emailAddress": {"address": addr}} for addr in clean_to],
        }
        if cc:
            clean_cc = [_assert_no_crlf(addr.strip(), "cc") for addr in cc if addr and addr.strip()]
            if clean_cc:
                payload["ccRecipients"] = [{"emailAddress": {"address": addr}} for addr in clean_cc]
        att_files = self._resolve_attachment_files(attachments)
        if att_files:
            payload["attachments"] = [
                {
                    "@odata.type": "#microsoft.graph.fileAttachment",
                    "name": fname,
                    "contentType": mime,
                    "contentBytes": base64.b64encode(raw_bytes).decode("ascii"),
                }
                for fname, raw_bytes, mime in att_files
            ]
        resp = self._request("POST", "/me/messages", retry_on_transient=False, json=payload)
        data = parse_json_object(resp, provider="Microsoft Graph")
        if not data.get("id"):
            raise ConnectorResponseError("Microsoft Graph create_draft response missing id")
        return data

    def update_draft(
        self,
        draft_id: str,
        *,
        to: list[str] | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if subject is not None:
            payload["subject"] = _assert_no_crlf(subject, "subject")
        if body is not None:
            payload["body"] = {"contentType": "Text", "content": body}
        if to is not None:
            payload["toRecipients"] = [
                {"emailAddress": {"address": _assert_no_crlf(addr.strip(), "to")}}
                for addr in to
                if addr and addr.strip()
            ]
        if cc is not None:
            payload["ccRecipients"] = [
                {"emailAddress": {"address": _assert_no_crlf(addr.strip(), "cc")}}
                for addr in cc
                if addr and addr.strip()
            ]
        resp = self._request("PATCH", f"/me/messages/{draft_id}", retry_on_transient=True, json=payload)
        return parse_json_object(resp, provider="Microsoft Graph")

    def send_draft(self, draft_id: str) -> dict[str, Any]:
        if not draft_id or not draft_id.strip():
            raise ValueError("draft_id is required")
        existing = self._get_sent_draft_receipt(draft_id)
        if existing is not None:
            return {
                "sent": True,
                "idempotent": True,
                "provider": "microsoft",
                "draft_id": draft_id,
                "external_id": existing["external_message_id"],
            }
        resp = self._request("POST", f"/me/messages/{draft_id}/send", retry_on_transient=False)
        parse_json_object(resp, provider="Microsoft Graph", allow_empty=True)
        self._record_sent_draft_receipt(draft_id, external_id=draft_id)
        return {"sent": True, "provider": "microsoft", "draft_id": draft_id, "external_id": draft_id}

    def manage_label(
        self, message_id: str, *, add_label: str | None = None, remove_label: str | None = None
    ) -> dict[str, Any]:
        if not (add_label or remove_label):
            raise ValueError("add_label or remove_label must be provided")
        get_resp = self._request("GET", f"/me/messages/{message_id}", params={"$select": "categories"})
        cur = parse_json_object(get_resp, provider="Microsoft Graph")
        cats = list(cur.get("categories") or []) if isinstance(cur.get("categories"), list) else []
        if add_label and add_label not in cats:
            cats.append(add_label)
        if remove_label and remove_label in cats:
            cats = [c for c in cats if c != remove_label]
        patch_resp = self._request(
            "PATCH",
            f"/me/messages/{message_id}",
            retry_on_transient=True,
            json={"categories": cats},
        )
        return parse_json_object(patch_resp, provider="Microsoft Graph")

    def download_attachment(
        self,
        message_id: str,
        attachment_name: str,
        *,
        destination_rel: str,
        allowed_workspaces: tuple[Path, ...],
    ) -> dict[str, Any]:
        root, dest = validate_workspace_path(destination_rel, allowed_workspaces or self._allowed_workspaces)
        resp = self._request("GET", f"/me/messages/{message_id}/attachments")
        data = parse_json_object(resp, provider="Microsoft Graph")
        atts = data.get("value", [])
        if not isinstance(atts, list):
            raise ConnectorResponseError("Microsoft Graph attachments response missing 'value' list")
        match = next(
            (a for a in atts if isinstance(a, dict) and a.get("name") == attachment_name),
            None,
        )
        if match is None:
            raise FileNotFoundError(
                f"Attachment '{attachment_name}' not found on Microsoft Graph message {message_id}"
            )
        raw_b64 = match.get("contentBytes")
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise ConnectorResponseError(
                f"Microsoft Graph attachment '{attachment_name}' missing contentBytes"
            )
        content_bytes = _b64_decode_standard(raw_b64)
        if len(content_bytes) > self._max_attachment_bytes:
            raise ValueError(
                f"Attachment '{attachment_name}' exceeds max allowed size ({self._max_attachment_bytes} bytes)"
            )
        return _atomic_write_attachment(
            root, dest, content_bytes, allowed_workspaces or self._allowed_workspaces
        )

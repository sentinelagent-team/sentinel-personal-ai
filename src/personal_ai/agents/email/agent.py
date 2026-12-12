"""Email Agent executing read, search, categorize, draft, and approved send operations."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from personal_ai.agents.base.agent import BaseAgent, verify_and_redeem_step
from personal_ai.integrations.email.providers import EmailProvider
from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorPermissionError,
    ConnectorRateLimitError,
    ConnectorTransientError,
)
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


class EmailAgent(BaseAgent):
    """Handles inbox reading, search, categorization, drafting, and approved sending."""

    def __init__(
        self,
        manifest: AgentManifest,
        provider: EmailProvider,
        *,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self.manifest = manifest
        self.provider = provider
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)

    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 15.0,
    ) -> ToolExecutionResult:
        blocked = verify_and_redeem_step(
            self.manifest,
            step,
            grant=grant,
            redeem_fn=redeem_fn,
            allowed_workspaces=self._allowed_workspaces,
        )
        if blocked is not None:
            return blocked

        args = step.arguments
        try:
            if step.tool_name == "email_read_inbox":
                msgs = self.provider.list_messages(
                    limit=int(args.get("limit", 20)), label=args.get("label")
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"messages": msgs, "count": len(msgs)},
                    verification_detail={"count": len(msgs)},
                )
            if step.tool_name == "email_search":
                msgs = self.provider.search_messages(
                    query=str(args.get("query", "")),
                    sender=str(args.get("sender", "")),
                    subject=str(args.get("subject", "")),
                    date_from=str(args.get("date_from", "")),
                    unread_only=bool(args.get("unread_only", False)),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"messages": msgs, "count": len(msgs)},
                    verification_detail={"count": len(msgs)},
                )
            if step.tool_name in {"email_summarize", "email_daily_summary"}:
                msgs = self.provider.list_messages(limit=50)
                important = [m for m in msgs if m.get("is_important")]
                unanswered = [m for m in msgs if m.get("needs_reply")]
                categories: dict[str, int] = {}
                for m in msgs:
                    cat = str(m.get("category", "general"))
                    categories[cat] = categories.get(cat, 0) + 1
                summary = (
                    f"Inbox total={len(msgs)}, important={len(important)}, "
                    f"unanswered={len(unanswered)}, categories={categories}."
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={
                        "summary": summary,
                        "total_messages": len(msgs),
                        "important_ids": [m["id"] for m in important],
                        "unanswered_ids": [m["id"] for m in unanswered],
                        "categories": categories,
                    },
                    verification_detail={"total_reviewed": len(msgs)},
                )
            if step.tool_name == "email_draft_reply":
                draft = self.provider.create_draft(
                    to=[str(x) for x in args.get("to", [])],
                    subject=str(args.get("subject", "(No subject)")),
                    body=str(args.get("body", "")),
                    cc=[str(x) for x in args.get("cc", [])],
                    attachments=[str(x) for x in args.get("attachments", [])],
                    reply_to_id=args.get("reply_to_id"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"draft": draft, "draft_id": draft["id"]},
                    verification_detail={"draft_id": draft["id"], "sent": False},
                )
            if step.tool_name == "email_edit_draft":
                draft = self.provider.update_draft(
                    str(args["draft_id"]),
                    to=args.get("to"),
                    subject=args.get("subject"),
                    body=args.get("body"),
                    attachments=args.get("attachments"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"draft": draft},
                    verification_detail={"draft_id": draft["id"]},
                )
            if step.tool_name in {"email_send", "email_forward"}:
                draft_id = args.get("draft_id")
                if not draft_id:
                    draft = self.provider.create_draft(
                        to=[str(x) for x in args.get("to", [])],
                        subject=str(args.get("subject", "")),
                        body=str(args.get("body", "")),
                        attachments=[str(x) for x in args.get("attachments", [])],
                        reply_to_id=args.get("reply_to_id"),
                    )
                    draft_id = draft["id"]
                receipt = self.provider.send_draft(str(draft_id))
                return ToolExecutionResult(
                    success=bool(receipt.get("sent")),
                    verified=bool(receipt.get("sent")),
                    tool_id=step.tool_name,
                    output=receipt,
                    verification_detail={"sent": bool(receipt.get("sent"))},
                )
            if step.tool_name == "email_manage_label":
                res = self.provider.manage_label(
                    str(args["message_id"]),
                    add_label=args.get("add_label"),
                    remove_label=args.get("remove_label"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=res,
                    verification_detail={"updated": True},
                )
            if step.tool_name == "email_download_attachment":
                dest_rel = str(
                    args.get("destination") or args.get("dest_path") or args.get("path") or ""
                )
                res = self.provider.download_attachment(
                    str(args["message_id"]),
                    str(args["attachment_name"]),
                    destination_rel=dest_rel,
                    allowed_workspaces=self._allowed_workspaces,
                )
                return ToolExecutionResult(
                    success=bool(res.get("saved")),
                    verified=bool(res.get("saved")),
                    tool_id=step.tool_name,
                    output=res,
                    verification_detail={"saved": True},
                )
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"Unsupported email tool '{step.tool_name}'",
            )
        except ConnectorRateLimitError as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
                verification_detail={
                    "retryable": True,
                    "rate_limited": True,
                    "retry_after_seconds": exc.retry_after_seconds,
                    "error_type": type(exc).__name__,
                },
            )
        except ConnectorTransientError as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
                verification_detail={
                    "retryable": True,
                    "rate_limited": False,
                    "error_type": type(exc).__name__,
                },
            )
        except (ConnectorAuthenticationError, ConnectorPermissionError) as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
                verification_detail={
                    "retryable": False,
                    "auth_error": isinstance(exc, ConnectorAuthenticationError),
                    "permission_error": isinstance(exc, ConnectorPermissionError),
                    "error_type": type(exc).__name__,
                },
            )
        except Exception as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
            )

    def list_drafts(self) -> list[dict[str, Any]]:
        if hasattr(self.provider, "list_drafts"):
            return self.provider.list_drafts()  # type: ignore[attr-defined]
        return []

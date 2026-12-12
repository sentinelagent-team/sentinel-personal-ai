"""Messaging Agent mediating official bot/sandbox conversations and approved sends."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from personal_ai.agents.base.agent import BaseAgent, verify_and_redeem_step
from personal_ai.integrations.errors import (
    ConnectorAuthenticationError,
    ConnectorPermissionError,
)
from personal_ai.integrations.messaging.providers import (
    MessagingProvider,
    MessagingRateLimitError,
    MessagingTransientError,
)
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


class MessagingAgent(BaseAgent):
    """Handles conversation reading, searching, summarizing, drafting, and approved sends."""

    def __init__(
        self,
        manifest: AgentManifest,
        provider: MessagingProvider,
        *,
        scheduled_service: Any | None = None,
    ) -> None:
        self.manifest = manifest
        self.provider = provider
        self.scheduled_service = scheduled_service

    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 15.0,
    ) -> ToolExecutionResult:
        blocked = verify_and_redeem_step(self.manifest, step, grant=grant, redeem_fn=redeem_fn)
        if blocked is not None:
            return blocked

        args = step.arguments
        try:
            if step.tool_name == "messaging_list_conversations":
                convs = self.provider.list_conversations()
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"conversations": convs, "count": len(convs)},
                    verification_detail={"count": len(convs)},
                )
            if step.tool_name == "messaging_read_messages":
                cid = str(args.get("conversation_id", "tg-chat-101"))
                msgs = self.provider.read_messages(cid, limit=int(args.get("limit", 30)))
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"conversation_id": cid, "messages": msgs, "count": len(msgs)},
                    verification_detail={"count": len(msgs)},
                )
            if step.tool_name == "messaging_search":
                hits = self.provider.search_messages(str(args.get("query", "")))
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"matches": hits, "count": len(hits)},
                    verification_detail={"count": len(hits)},
                )
            if step.tool_name == "messaging_summarize":
                cid = str(args.get("conversation_id", "tg-chat-101"))
                msgs = self.provider.read_messages(cid, limit=50)
                important = [
                    m for m in msgs
                    if any(w in str(m.get("body_text", "")).lower() for w in ("urgent", "status", "backup", "deadline"))
                ]
                summary = f"Conversation {cid}: {len(msgs)} message(s), {len(important)} flagged important."
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"conversation_id": cid, "summary": summary, "important_count": len(important)},
                    verification_detail={"message_count": len(msgs)},
                )
            if step.tool_name == "messaging_suggest_reply":
                cid = str(args.get("conversation_id", "tg-chat-101"))
                msgs = self.provider.read_messages(cid, limit=5)
                last_body = msgs[-1]["body_text"] if msgs else ""
                suggested = (
                    f"Thanks for the message regarding '{last_body[:50]}'. "
                    "Here is the verified status update."
                    if last_body
                    else "Thanks for reaching out — I will follow up shortly."
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"conversation_id": cid, "suggested_reply": suggested, "sent": False},
                    verification_detail={"draft_only": True},
                )
            if step.tool_name == "messaging_send":
                cid = str(args.get("conversation_id", "tg-chat-101"))
                text = str(args.get("text", "")).strip()
                if not text:
                    return ToolExecutionResult(
                        success=False,
                        verified=False,
                        tool_id=step.tool_name,
                        error_message="Message text cannot be empty",
                    )
                digest_prefix = grant.argument_digest[:16] if grant else ""
                idem = str(args.get("idempotency_key") or f"{step.step_id}:{digest_prefix}")
                res = self.provider.send_message(
                    conversation_id=cid,
                    text=text,
                    idempotency_key=idem,
                    scheduled_for=None,
                )
                return ToolExecutionResult(
                    success=bool(res.get("sent")),
                    verified=bool(res.get("sent")),
                    tool_id=step.tool_name,
                    output=res,
                    verification_detail={"sent": bool(res.get("sent"))},
                )
            if step.tool_name == "messaging_schedule":
                cid = str(args.get("conversation_id", "tg-chat-101"))
                text = str(args.get("text", "")).strip()
                if not text:
                    return ToolExecutionResult(
                        success=False,
                        verified=False,
                        tool_id=step.tool_name,
                        error_message="Message text cannot be empty",
                    )
                if self.scheduled_service is None:
                    return ToolExecutionResult(
                        success=False,
                        verified=False,
                        tool_id=step.tool_name,
                        error_message="ScheduledMessagingService is required for messaging_schedule",
                    )
                created = self.scheduled_service.schedule_message(
                    conversation_id=cid,
                    text=text,
                    scheduled_for=args.get("scheduled_for"),
                    tz_name=args.get("timezone"),
                    idempotency_key=args.get("idempotency_key"),
                    source_task_id=grant.task_id if grant else None,
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={
                        "scheduled": True,
                        "pending_approval": True,
                        "job": created["job"],
                        "dispatch_task_id": created["task"].id,
                        "approval_id": created["approval"].id,
                    },
                    verification_detail={
                        "scheduled_job_id": created["job"]["id"],
                        "approval_id": created["approval"].id,
                    },
                )
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"Unsupported messaging tool '{step.tool_name}'",
            )
        except Exception as exc:
            return self._error_result(step.tool_name, exc)

    @staticmethod
    def _error_result(tool_name: str, exc: Exception) -> ToolExecutionResult:
        if isinstance(exc, MessagingRateLimitError):
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
                verification_detail={
                    "retryable": True,
                    "rate_limited": True,
                    "retry_after_seconds": exc.retry_after_seconds,
                    "error_type": type(exc).__name__,
                },
            )
        if isinstance(exc, MessagingTransientError):
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
                verification_detail={
                    "retryable": True,
                    "rate_limited": False,
                    "error_type": type(exc).__name__,
                },
            )
        if isinstance(exc, (ConnectorAuthenticationError, ConnectorPermissionError)):
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
                verification_detail={
                    "retryable": False,
                    "auth_error": isinstance(exc, ConnectorAuthenticationError),
                    "permission_error": isinstance(exc, ConnectorPermissionError),
                    "error_type": type(exc).__name__,
                },
            )
        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=tool_name,
            error_message=f"{type(exc).__name__}: {exc}",
        )

    def execute_retry_send(
        self,
        step: PlannedStep,
        *,
        authorized_grant_id: str,
        canonical_digest: str,
    ) -> ToolExecutionResult:
        """Retry an idempotent send after transient provider failure under verified prior grant."""
        if step.tool_name != "messaging_send" or not authorized_grant_id:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message="Invalid retry send invocation",
            )
        args = step.arguments
        cid = str(args.get("conversation_id", "tg-chat-101"))
        text = str(args.get("text", "")).strip()
        if not text:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message="Message text cannot be empty",
            )
        idem = str(args.get("idempotency_key") or f"{step.step_id}:{canonical_digest[:16]}")
        try:
            res = self.provider.send_message(
                conversation_id=cid,
                text=text,
                idempotency_key=idem,
                scheduled_for=None,
            )
            return ToolExecutionResult(
                success=bool(res.get("sent")),
                verified=bool(res.get("sent")),
                tool_id=step.tool_name,
                output=res,
                verification_detail={"sent": bool(res.get("sent")), "prior_grant_id": authorized_grant_id},
            )
        except Exception as exc:
            return self._error_result(step.tool_name, exc)

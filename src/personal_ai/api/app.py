"""FastAPI HTTP dashboard and operator API for Sentinel Personal AI."""

from __future__ import annotations

import hmac
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from personal_ai.core.approvals.manager import SelfApprovalRejectedError
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.computer.executor import WorkspaceBoundaryError
from personal_ai.integrations.errors import (
    ConnectorError,
    ConnectorNotFoundError,
    ConnectorPermissionError,
    ConnectorRateLimitError,
)

_FRONTEND_INDEX = Path(__file__).resolve().parents[1] / "frontend" / "index.html"


class CommandSubmitBody(BaseModel):
    command_text: str = Field(min_length=1, max_length=2000)
    execute: bool = True


class ApprovalDecisionBody(BaseModel):
    approve: bool
    reason: str | None = Field(default=None, max_length=300)


class StepEditBody(BaseModel):
    arguments: dict[str, Any]


class AgentToggleBody(BaseModel):
    enabled: bool


class EmailDraftBody(BaseModel):
    to: list[str] = Field(min_length=1)
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=20000)
    cc: list[str] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)


class MessagingInboundBody(BaseModel):
    conversation_id: str = "tg-chat-101"
    sender: str = "Operator"
    text: str = Field(min_length=1, max_length=4000)


class ScheduledMessageBody(BaseModel):
    conversation_id: str = "tg-chat-101"
    text: str = Field(min_length=1, max_length=4000)
    scheduled_for: str
    timezone: str | None = None
    idempotency_key: str | None = None


class DailyTaskBody(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    notes: str = ""
    due_at: str | None = None
    priority: str = "normal"
    recurrence_rule: str | None = None
    timezone: str | None = None


class DailyReminderBody(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    remind_at: str | None = None
    timezone: str | None = None
    recurrence_rule: str | None = None


class DailyEventBody(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    start_at: str
    end_at: str | None = None
    timezone: str | None = None
    location: str = ""
    notes: str = ""


class KnowledgeImportTextBody(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1, max_length=200000)
    collection: str = "general"
    tags: list[str] = Field(default_factory=list)


class KnowledgeImportFileBody(BaseModel):
    path: str = Field(min_length=1, max_length=1000)
    title: str | None = None
    collection: str = "general"
    tags: list[str] = Field(default_factory=list)


class KnowledgeAskBody(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    collection: str | None = None
    limit: int = 5


class VoiceInputBody(BaseModel):
    text: str = Field(min_length=1, max_length=4000)
    speak_aloud: bool = False


class IncomingCallBody(BaseModel):
    caller: str = Field(min_length=1, max_length=120)
    call_id: str | None = Field(default=None, max_length=80)
    timeout_sec: float | None = Field(default=None, gt=0, le=300)


def _is_loopback_origin(origin: str) -> bool:
    try:
        parsed = urlparse(origin)
        return parsed.scheme in {"http", "https"} and parsed.hostname in {
            "127.0.0.1",
            "localhost",
            "::1",
        }
    except ValueError:
        return False


def _raise_email_http_error(exc: Exception, *, default_status: int = 503) -> None:
    if isinstance(exc, ConnectorRateLimitError):
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(int(max(1, exc.retry_after_seconds)))},
        ) from exc
    if isinstance(exc, (ConnectorPermissionError, WorkspaceBoundaryError)):
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if isinstance(exc, (ConnectorNotFoundError, KeyError)):
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if isinstance(exc, ConnectorError):
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if isinstance(exc, (ValueError, FileNotFoundError)):
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    raise HTTPException(status_code=default_status, detail=str(exc)) from exc


def create_app(centre: PersonalAICommandCentre) -> FastAPI:
    """Construct the FastAPI application bound to a CommandCentre instance."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await centre.background_worker.start()
        await centre.telegram_worker.start()
        try:
            yield
        finally:
            await centre.telegram_worker.stop()
            await centre.background_worker.stop()

    app = FastAPI(title="Sentinel Personal AI", version="0.1.0", lifespan=lifespan)

    def require_operator_auth(
        request: Request,
        authorization: str | None = Header(default=None),
        origin: str | None = Header(default=None),
        referer: str | None = Header(default=None),
        x_personalai_actor: str | None = Header(default=None),
    ) -> str:
        # Block cross-site webpage requests even if caller tricks browser into submitting forms/fetch
        if origin is not None and not _is_loopback_origin(origin):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin web requests are forbidden",
            )
        if referer is not None and not _is_loopback_origin(referer):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="External referer requests are forbidden",
            )

        if not authorization:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer operator token",
            )
        parts = authorization.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Authorization header format",
            )
        supplied = parts[1].strip()
        if not hmac.compare_digest(supplied, centre.settings.operator_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid operator token",
            )

        actor = (x_personalai_actor or "operator").strip() or "operator"
        return actor

    @app.get("/", response_class=HTMLResponse)
    def dashboard_page() -> HTMLResponse:
        if _FRONTEND_INDEX.is_file():
            html = _FRONTEND_INDEX.read_text(encoding="utf-8")
        else:
            html = "<html><body><h1>Sentinel Personal AI</h1><p>Frontend missing.</p></body></html>"
        return HTMLResponse(
            content=html,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'unsafe-inline'; "
                    "style-src 'unsafe-inline'; connect-src 'self'"
                ),
            },
        )

    @app.get("/api/health")
    def health() -> JSONResponse:
        diag = centre.operational_health()
        state = str(diag.get("status") or "failed")
        http_code = 200 if state in {"healthy", "degraded"} else 503
        return JSONResponse(
            {
                "status": state,
                "health_state": state,
                "service": "sentinel-personal-ai",
                "version": "0.1.0",
                "worker_status": diag.get("worker_status", "stopped"),
                "components": diag.get("components", {}),
            },
            status_code=http_code,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/workers/health")
    def workers_health(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return {"worker": centre.background_worker.status()}

    @app.get("/api/state")
    def get_state(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return centre.dashboard_state()

    @app.post("/api/commands")
    def submit_command(
        body: CommandSubmitBody,
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            task = centre.submit_command(body.command_text, execute=body.execute)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"task": task.model_dump()}

    @app.get("/api/tasks")
    def list_tasks(
        status_filter: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=20, ge=1, le=100),
        include_audit: bool = Query(default=False),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            tasks = centre.get_task_history(
                status=status_filter, limit=limit, include_audit=include_audit
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "tasks": tasks,
            "count": len(tasks),
            "status_filter": status_filter,
            "limit": limit,
        }

    @app.get("/api/tasks/{task_id}")
    def get_task(task_id: str, _actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        task = centre.task_manager.get_task(task_id)
        if task is None:
            raise HTTPException(status_code=404, detail="Task not found")
        return {"task": task.model_dump()}

    @app.post("/api/tasks/{task_id}/steps/{step_id}/edit")
    def edit_step(
        task_id: str,
        step_id: str,
        body: StepEditBody,
        actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            task = centre.edit_step(
                task_id, step_id, new_arguments=body.arguments, actor_id=actor
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"task": task.model_dump()}

    @app.post("/api/tasks/{task_id}/resume")
    def resume_task(task_id: str, _actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        try:
            task = centre.resume_task(task_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"task": task.model_dump()}

    @app.post("/api/tasks/{task_id}/cancel")
    def cancel_task(
        task_id: str, actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        try:
            task = centre.cancel_task(task_id, actor_id=actor)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"task": task.model_dump()}

    @app.post("/api/outcomes/reconcile")
    def reconcile_outcomes(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return centre.reconcile_pending_outcomes()

    @app.post("/api/approvals/{approval_id}/decide")
    def decide_approval(
        approval_id: str,
        body: ApprovalDecisionBody,
        actor: str = Depends(require_operator_auth),
        x_personalai_actor_type: str | None = Header(default="operator"),
    ) -> dict[str, Any]:
        actor_is_operator = (x_personalai_actor_type or "operator").strip().lower() == "operator"
        try:
            decided, task = centre.approve_request(
                approval_id,
                approve=body.approve,
                actor_id=actor,
                actor_is_operator=actor_is_operator,
                reason=body.reason,
                resume=True,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except SelfApprovalRejectedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {
            "approval": decided.model_dump(),
            "task": task.model_dump() if task else None,
        }

    # --- Agent Management & Audit ---

    @app.post("/api/agents/{agent_id}/toggle")
    def toggle_agent(
        agent_id: str,
        body: AgentToggleBody,
        actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            manifest = centre.agent_registry.set_enabled(agent_id, body.enabled)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        centre.audit.record(
            trace_id="operator-ui",
            actor_id=actor,
            event_type="AGENT_TOGGLED",
            decision="ENABLED" if body.enabled else "DISABLED",
            details={"agent_id": agent_id, "status": manifest.status.value},
        )
        return {"agent": manifest.model_dump()}

    @app.get("/api/audit")
    def list_audit(
        task_id: str | None = Query(default=None),
        trace_id: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        events = centre.audit.list_events(task_id=task_id, trace_id=trace_id, limit=limit)
        return {"events": [e.model_dump() for e in events], "count": len(events)}

    # --- Email Agent Routes ---

    @app.get("/api/email/status")
    def email_status(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return centre.email_provider.status()

    @app.get("/api/email/inbox")
    def email_inbox(
        limit: int = Query(default=25, ge=1, le=100),
        label: str | None = Query(default=None),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            msgs = centre.email_provider.list_messages(limit=limit, label=label)
        except Exception as exc:
            _raise_email_http_error(exc, default_status=503)
        return {"messages": msgs, "count": len(msgs)}

    @app.get("/api/email/search")
    def email_search(
        q: str = Query(default=""),
        sender: str = Query(default=""),
        unread_only: bool = Query(default=False),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            msgs = centre.email_provider.search_messages(query=q, sender=sender, unread_only=unread_only)
        except Exception as exc:
            _raise_email_http_error(exc, default_status=503)
        return {"messages": msgs, "count": len(msgs)}

    @app.get("/api/email/drafts")
    def email_drafts(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        try:
            drafts = centre.email_provider.list_drafts() if hasattr(centre.email_provider, "list_drafts") else []
        except Exception as exc:
            _raise_email_http_error(exc, default_status=503)
        return {"drafts": drafts, "count": len(drafts)}

    @app.post("/api/email/drafts")
    def create_email_draft(
        body: EmailDraftBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        try:
            draft = centre.email_provider.create_draft(
                to=body.to,
                subject=body.subject,
                body=body.body,
                cc=body.cc,
                attachments=body.attachments,
            )
        except Exception as exc:
            _raise_email_http_error(exc, default_status=400)
        return {"draft": draft}

    @app.put("/api/email/drafts/{draft_id}")
    def update_email_draft(
        draft_id: str,
        body: EmailDraftBody,
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            draft = centre.email_provider.update_draft(
                draft_id,
                to=body.to,
                subject=body.subject,
                body=body.body,
                cc=body.cc,
                attachments=body.attachments,
            )
        except Exception as exc:
            _raise_email_http_error(exc, default_status=400)
        return {"draft": draft}

    @app.post("/api/email/drafts/{draft_id}/request-send")
    def request_email_draft_send(
        draft_id: str,
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            task = centre.request_draft_send(draft_id)
        except Exception as exc:
            _raise_email_http_error(exc, default_status=400)
        return {
            "task": task.model_dump(),
            "approval": task.approvals[-1].model_dump() if task.approvals else None,
        }

    @app.post("/api/email/oauth/authorize")
    def email_oauth_authorize(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        if hasattr(centre.email_provider, "build_authorization_url"):
            try:
                url = centre.email_provider.build_authorization_url(state=secrets.token_urlsafe(16))  # type: ignore[attr-defined]
                return {"authorization_url": url}
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "authorization_url": None,
            "note": f"Active email provider '{centre.email_provider.provider_name}' uses local mock mode.",
        }

    @app.post("/api/email/disconnect")
    def email_disconnect(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        if hasattr(centre.email_provider, "disconnect"):
            centre.email_provider.disconnect()  # type: ignore[attr-defined]
        return {"disconnected": True}

    # --- Messaging Agent Routes ---

    @app.get("/api/messaging/status")
    def messaging_status(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return centre.messaging_provider.status()

    @app.get("/api/telegram/status")
    def telegram_mobile_status(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return {"telegram": centre.telegram_mobile.status()}

    @app.post("/api/telegram/poll-once")
    def telegram_mobile_poll_once(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return {"poll": centre.telegram_worker.poll_once()}

    @app.post("/api/telegram/notifications/flush")
    def telegram_mobile_flush_notifications(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return {"notifications": centre.telegram_mobile.flush_notifications()}

    @app.get("/api/messaging/conversations")
    def messaging_conversations(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        convs = centre.messaging_provider.list_conversations()
        return {"conversations": convs, "count": len(convs)}

    @app.get("/api/messaging/conversations/{conversation_id}/messages")
    def messaging_messages(
        conversation_id: str, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        msgs = centre.messaging_provider.read_messages(conversation_id)
        return {"conversation_id": conversation_id, "messages": msgs, "count": len(msgs)}

    @app.post("/api/messaging/sandbox/inbound")
    def messaging_sandbox_inbound(
        body: MessagingInboundBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        if not hasattr(centre.messaging_provider, "record_inbound_update"):
            raise HTTPException(status_code=400, detail="Inbound sandbox recording unavailable on active provider")
        chat_id = body.conversation_id.replace("tg-chat-", "") or "101"
        msg = centre.messaging_provider.record_inbound_update(  # type: ignore[attr-defined]
            {
                "update_id": f"op-{secrets.token_hex(4)}",
                "message": {
                    "chat": {"id": chat_id, "title": "Operator Sandbox Chat"},
                    "from": {"username": body.sender},
                    "text": body.text,
                },
            }
        )
        return {"message": msg}

    @app.post("/api/messaging/telegram/webhook")
    async def telegram_webhook(request: Request) -> dict[str, Any]:
        headers = {k: v for k, v in request.headers.items()}
        if not centre.messaging_provider.verify_webhook(headers=headers):
            raise HTTPException(status_code=403, detail="Invalid Telegram webhook secret token")
        payload = await request.json()
        mobile_res: dict[str, Any] | None = None
        if centre.telegram_mobile.enabled and not centre.settings.telegram_polling_enabled:
            mobile_res = centre.telegram_mobile.process_update(payload)
        if hasattr(centre.messaging_provider, "record_inbound_update"):
            rec = centre.messaging_provider.record_inbound_update(payload)  # type: ignore[attr-defined]
            return {"accepted": True, "recorded": rec, "mobile": mobile_res}
        return {"accepted": True, "mobile": mobile_res}

    @app.get("/api/messaging/scheduled")
    def list_scheduled_messages(
        status_filter: str | None = Query(default=None, alias="status"),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        jobs = centre.scheduled_messaging.list_jobs(status=status_filter)
        return {"scheduled_messages": jobs, "count": len(jobs)}

    @app.post("/api/messaging/scheduled")
    def create_scheduled_message(
        body: ScheduledMessageBody,
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        try:
            res = centre.schedule_message(
                conversation_id=body.conversation_id,
                text=body.text,
                scheduled_for=body.scheduled_for,
                tz_name=body.timezone,
                idempotency_key=body.idempotency_key,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "job": res["job"],
            "task": res["task"].model_dump(),
            "approval": res["approval"].model_dump(),
        }

    @app.post("/api/messaging/scheduled/{job_id}/cancel")
    def cancel_scheduled_message(
        job_id: str,
        actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        job = centre.scheduled_messaging.cancel_job(job_id, actor_id=actor)
        if job is None:
            raise HTTPException(status_code=404, detail="Scheduled message job not found")
        return {"job": job}

    # --- Daily Assistant Routes ---

    @app.get("/api/daily/tasks")
    def list_daily_tasks(
        include_completed: bool = Query(default=True),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        tasks = centre.daily_store.list_tasks(include_completed=include_completed)
        return {"tasks": tasks, "count": len(tasks)}

    @app.post("/api/daily/tasks")
    def create_daily_task(
        body: DailyTaskBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        task = centre.daily_store.create_task(
            title=body.title,
            notes=body.notes,
            due_at=body.due_at,
            priority=body.priority,
            recurrence_rule=body.recurrence_rule,
            tz_name=body.timezone,
        )
        return {"task": task}

    @app.post("/api/daily/tasks/{task_id}/complete")
    def complete_daily_task(
        task_id: str, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        try:
            return centre.daily_store.complete_task(task_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/daily/reminders")
    def list_daily_reminders(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        items = centre.daily_store.list_reminders()
        return {"reminders": items, "count": len(items)}

    @app.post("/api/daily/reminders")
    def create_daily_reminder(
        body: DailyReminderBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        rem = centre.daily_store.create_reminder(
            title=body.title,
            remind_at=body.remind_at,
            tz_name=body.timezone,
            recurrence_rule=body.recurrence_rule,
        )
        return {"reminder": rem}

    @app.post("/api/daily/reminders/poll")
    def poll_daily_reminders(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        fired = centre.daily_store.poll_due_reminders()
        return {"fired": fired, "count": len(fired)}

    @app.get("/api/daily/events")
    def list_daily_events(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        items = centre.daily_store.list_events()
        return {"events": items, "count": len(items)}

    @app.post("/api/daily/events")
    def create_daily_event(
        body: DailyEventBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        ev = centre.daily_store.schedule_event(
            title=body.title,
            start_at=body.start_at,
            end_at=body.end_at,
            tz_name=body.timezone,
            location=body.location,
            notes=body.notes,
        )
        return {"event": ev}

    @app.get("/api/daily/briefing")
    def get_daily_briefing(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return centre.daily_store.generate_daily_briefing()

    # --- Knowledge Agent Routes ---

    @app.get("/api/knowledge/documents")
    def list_knowledge_docs(
        collection: str | None = Query(default=None),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        docs = centre.knowledge_store.list_documents(collection=collection)
        return {"documents": docs, "count": len(docs)}

    @app.post("/api/knowledge/import-text")
    def import_knowledge_text(
        body: KnowledgeImportTextBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        try:
            doc = centre.knowledge_store.import_text(
                title=body.title, content=body.content, collection=body.collection, tags=body.tags
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"document": doc}

    @app.post("/api/knowledge/import-file")
    def import_knowledge_file(
        body: KnowledgeImportFileBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        try:
            doc = centre.knowledge_store.import_file(
                path=body.path, title=body.title, collection=body.collection, tags=body.tags
            )
        except WorkspaceBoundaryError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"document": doc}

    @app.get("/api/knowledge/search")
    def search_knowledge(
        q: str = Query(default=""),
        collection: str | None = Query(default=None),
        _actor: str = Depends(require_operator_auth),
    ) -> dict[str, Any]:
        hits = centre.knowledge_store.search(q, collection=collection)
        return {"hits": hits, "count": len(hits)}

    @app.post("/api/knowledge/ask")
    def ask_knowledge(
        body: KnowledgeAskBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        return centre.knowledge_store.answer_question(
            body.question, collection=body.collection, limit=body.limit
        )

    # --- Voice & Call Agent Routes ---

    @app.get("/api/voice/history")
    def voice_history(_actor: str = Depends(require_operator_auth)) -> dict[str, Any]:
        return {
            "interactions": centre.voice_service.list_interactions(),
            "telephony": centre.voice_service.telephony.status(),
        }

    @app.post("/api/voice/speak")
    def voice_speak(
        body: VoiceInputBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        return centre.voice_service.speak(body.text, speak_aloud=body.speak_aloud)

    @app.post("/api/voice/command")
    def voice_command(
        body: VoiceInputBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        task = centre.submit_command(body.text, execute=True)
        resp_text = task.summary or f"Task {task.id} status: {task.status.value}"
        tts_res = centre.voice_service.tts.speak(resp_text, speak_aloud=body.speak_aloud)
        rec = centre.voice_service.record_interaction(
            mode="voice_command",
            input_transcript=body.text,
            response_text=resp_text,
            task_id=task.id,
        )
        return {"interaction": rec, "speech": tts_res, "task": task.model_dump()}

    @app.post("/api/voice/incoming-call")
    def voice_incoming_call(
        body: IncomingCallBody, _actor: str = Depends(require_operator_auth)
    ) -> dict[str, Any]:
        res = centre.telegram_mobile.notify_incoming_call(
            caller=body.caller,
            call_id=body.call_id,
            timeout_sec=body.timeout_sec,
        )
        return {
            "call_id": res["call_id"],
            "timeout_sec": res["timeout_sec"],
            "task": res["task"].model_dump(),
            "approval": res["approval"].model_dump(),
        }

    return app

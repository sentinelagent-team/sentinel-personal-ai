"""Personal AI Command Centre composing all managers, agents, and SentinelAgent client."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone
from threading import RLock
from typing import Any
from uuid import uuid4

import httpx

from personal_ai.agents.base.agent import BaseAgent
from personal_ai.agents.computer.agent import PersonalComputerAgent
from personal_ai.agents.daily.agent import DailyAgent
from personal_ai.agents.email.agent import EmailAgent
from personal_ai.agents.knowledge.agent import KnowledgeAgent
from personal_ai.agents.messaging.agent import MessagingAgent
from personal_ai.agents.voice.agent import VoiceAgent
from personal_ai.config.settings import Settings
from personal_ai.core.agent_registry.registry import AgentRegistry
from personal_ai.core.approvals.manager import ApprovalManager
from personal_ai.core.audit.manager import AuditManager
from personal_ai.core.model_manager.manager import ModelManager
from personal_ai.core.orchestrator.orchestrator import LangGraphTaskOrchestrator
from personal_ai.core.permissions.manager import PermissionManager
from personal_ai.core.scheduler.worker import BackgroundSchedulingWorker
from personal_ai.core.task_manager.manager import TaskManager
from personal_ai.core.tool_registry.registry import ToolRegistry
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.integrations.computer.executor import WindowsWorkspaceExecutor
from personal_ai.integrations.daily.scheduler import DailyAssistantStore
from personal_ai.integrations.email.providers import (
    EmailProvider,
    GmailOAuthProvider,
    MicrosoftGraphEmailProvider,
    MockEmailProvider,
)
from personal_ai.integrations.knowledge.store import KnowledgeStore
from personal_ai.integrations.llm.providers import ModelProvider
from personal_ai.integrations.messaging.providers import (
    MessagingProvider,
    MockMessagingProvider,
    TelegramBotProvider,
    WhatsAppBusinessProvider,
)
from personal_ai.integrations.messaging.scheduled import ScheduledMessagingService
from personal_ai.integrations.sentinelagent.client import (
    HttpSentinelAgentClient,
    MockSentinelAgentClient,
    SecurityClient,
    SecurityClientError,
)
from personal_ai.integrations.telegram import (
    TelegramMobileCommandCentre,
    TelegramPollingWorker,
    TelegramTwoStepApprovalCoordinator,
)
from personal_ai.integrations.voice.providers import (
    FallbackVoiceProvider,
    GatedTelephonyProvider,
    VoiceService,
    WindowsSystemSpeechProvider,
)
from personal_ai.schemas.agents import AgentManifest, AgentStatus
from personal_ai.schemas.security import ActionOutcomeRecord
from personal_ai.schemas.tasks import (
    ApprovalRequest,
    ApprovalStatus,
    ExecutionPlan,
    PlannedStep,
    StepStatus,
    TaskRecord,
    TaskStatus,
)
from personal_ai.security.operator_signing import (
    OperatorApprovalSigner,
    load_or_create_operator_signer,
)
from personal_ai.security.redaction import SecretRedactingFilter, redact_data
from personal_ai.security.secret_store import ProtectedSecretStore

logger = logging.getLogger(__name__)


class PersonalAICommandCentre:
    """Central coordinator accepting commands, planning work, and delegating securely."""

    def __init__(
        self,
        settings: Settings,
        *,
        security_client: SecurityClient | None = None,
        model_provider: ModelProvider | None = None,
        app_launcher_override: Callable[[str, list[str]], dict[str, Any]] | None = None,
        telegram_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self._owns_security_client = security_client is None
        self._exec_lock = RLock()
        self._redacting_filter = SecretRedactingFilter(settings.secret_values())
        logging.getLogger("personal_ai").addFilter(self._redacting_filter)

        self.store = SQLiteStore(
            settings.resolved_db_path(),
            secret_values=settings.secret_values(),
        )
        self.secret_store = ProtectedSecretStore(
            settings.resolved_vault_path(),
            session_secret=settings.session_secret,
        )
        self.audit = AuditManager(self.store, secret_values=settings.secret_values())
        self.agent_registry = AgentRegistry(self.store)
        self.tool_registry = ToolRegistry()
        self.operator_signer: OperatorApprovalSigner = load_or_create_operator_signer(settings)
        self.approval_manager = ApprovalManager(
            self.store,
            self.agent_registry,
            self.audit,
            approval_ttl_seconds=settings.approval_ttl_seconds,
            operator_signer=self.operator_signer,
        )
        self.model_manager = ModelManager(settings, provider_override=model_provider)
        self.task_manager = TaskManager(self.store, self.approval_manager, self.audit)

        if security_client is not None:
            self.security_client = security_client
            if isinstance(self.security_client, MockSentinelAgentClient):
                self.security_client.register_trusted_operator_keys(
                    self.operator_signer.public_key_mapping()
                )
        elif settings.security_mode == "http":
            self.security_client = HttpSentinelAgentClient(
                settings.sentinel_base_url,
                api_token=settings.sentinel_api_token,
                sender_secret=settings.sentinel_sender_secret,
                runtime_secrets=settings.sentinel_runtime_secrets,
                expected_service_id=settings.sentinel_expected_service_id,
                connect_timeout_sec=settings.sentinel_connect_timeout_sec,
                decision_timeout_sec=settings.sentinel_decision_timeout_sec,
            )
        else:
            self.security_client = MockSentinelAgentClient(
                service_id=settings.sentinel_expected_service_id,
                grant_ttl_sec=settings.grant_ttl_sec,
                trusted_operator_keys=self.operator_signer.public_key_mapping(),
            )

        self.permission_manager = PermissionManager(
            agent_registry=self.agent_registry,
            tool_registry=self.tool_registry,
            security_client=self.security_client,
            approval_manager=self.approval_manager,
            audit_manager=self.audit,
            fail_closed=settings.security_fail_closed,
            allowed_workspaces=settings.resolved_workspaces(),
        )

        self.executor = WindowsWorkspaceExecutor(
            allowed_workspaces=settings.resolved_workspaces(),
            allowed_apps=settings.allowed_apps,
            app_launcher_override=app_launcher_override,
        )

        # Initialize domain providers/stores for Agents 2-6
        if settings.email_provider == "gmail":
            self.email_provider: EmailProvider = GmailOAuthProvider(
                settings,
                self.store,
                self.secret_store,
                allowed_workspaces=settings.resolved_workspaces(),
            )
        elif settings.email_provider == "microsoft":
            self.email_provider = MicrosoftGraphEmailProvider(
                settings,
                self.store,
                self.secret_store,
                allowed_workspaces=settings.resolved_workspaces(),
            )
        else:
            self.email_provider = MockEmailProvider(self.store)

        if settings.messaging_provider == "telegram":
            self.messaging_provider: MessagingProvider = TelegramBotProvider(settings, self.store)
        elif settings.messaging_provider == "whatsapp":
            self.messaging_provider = WhatsAppBusinessProvider(settings)
        else:
            self.messaging_provider = MockMessagingProvider(
                self.store,
                webhook_secret=settings.telegram_webhook_secret or "mock-telegram-webhook-secret",
            )

        self.daily_store = DailyAssistantStore(
            self.store,
            default_timezone=settings.timezone,
            audit=self.audit,
            claim_lease_sec=settings.worker_claim_lease_sec,
            retry_base_backoff_sec=settings.worker_retry_base_backoff_sec,
            retry_max_backoff_sec=settings.worker_retry_max_backoff_sec,
            default_max_attempts=settings.reminder_max_attempts,
        )
        self.knowledge_store = KnowledgeStore(
            self.store, allowed_workspaces=settings.resolved_workspaces()
        )
        stt_provider = FallbackVoiceProvider(whisper_cli_path=settings.whisper_cli_path)
        tts_provider = (
            WindowsSystemSpeechProvider()
            if settings.voice_provider == "windows_speech"
            else stt_provider
        )
        self.voice_service = VoiceService(
            self.store,
            stt=stt_provider,
            tts=tts_provider,
            telephony=GatedTelephonyProvider(enabled=settings.telephony_enabled),
            allowed_workspaces=settings.resolved_workspaces(),
        )

        computer_manifest = self.agent_registry.get("computer-agent")
        email_manifest = self.agent_registry.get("email-agent")
        messaging_manifest = self.agent_registry.get("messaging-agent")
        daily_manifest = self.agent_registry.get("daily-agent")
        knowledge_manifest = self.agent_registry.get("knowledge-agent")
        voice_manifest = self.agent_registry.get("voice-agent")
        assert (
            computer_manifest
            and email_manifest
            and messaging_manifest
            and daily_manifest
            and knowledge_manifest
            and voice_manifest
        )

        voice_agent = VoiceAgent(
            voice_manifest,
            self.voice_service,
            allowed_workspaces=settings.resolved_workspaces(),
        )
        voice_agent.set_command_dispatcher(
            lambda cmd: (
                lambda t: {"task_id": t.id, "status": t.status.value, "summary": t.summary}
            )(self.submit_command(cmd))
        )

        messaging_agent = MessagingAgent(messaging_manifest, self.messaging_provider)
        self.scheduled_messaging = ScheduledMessagingService(
            store=self.store,
            task_manager=self.task_manager,
            approval_manager=self.approval_manager,
            permission_manager=self.permission_manager,
            agent_registry=self.agent_registry,
            audit_manager=self.audit,
            messaging_agent=messaging_agent,
            default_timezone=settings.timezone,
            claim_lease_sec=settings.worker_claim_lease_sec,
            retry_base_backoff_sec=settings.worker_retry_base_backoff_sec,
            retry_max_backoff_sec=settings.worker_retry_max_backoff_sec,
            default_max_attempts=settings.scheduled_message_max_attempts,
        )
        messaging_agent.scheduled_service = self.scheduled_messaging
        self.background_worker = BackgroundSchedulingWorker(
            store=self.store,
            daily_store=self.daily_store,
            scheduled_messaging=self.scheduled_messaging,
            audit=self.audit,
            enabled=settings.background_workers_enabled,
            poll_interval_sec=settings.worker_poll_interval_sec,
            claim_lease_sec=settings.worker_claim_lease_sec,
        )

        self.agents: dict[str, BaseAgent] = {
            "computer-agent": PersonalComputerAgent(computer_manifest, self.executor),
            "email-agent": EmailAgent(
                email_manifest,
                self.email_provider,
                allowed_workspaces=settings.resolved_workspaces(),
            ),
            "messaging-agent": messaging_agent,
            "daily-agent": DailyAgent(daily_manifest, self.daily_store),
            "knowledge-agent": KnowledgeAgent(
                knowledge_manifest,
                self.knowledge_store,
                allowed_workspaces=settings.resolved_workspaces(),
            ),
            "voice-agent": voice_agent,
        }

        self.orchestrator = LangGraphTaskOrchestrator(
            store=self.store,
            task_manager=self.task_manager,
            agent_registry=self.agent_registry,
            tool_registry=self.tool_registry,
            permission_manager=self.permission_manager,
            approval_manager=self.approval_manager,
            audit_manager=self.audit,
            model_manager=self.model_manager,
            agents=self.agents,
            allowed_workspaces=settings.resolved_workspaces(),
        )

        self.telegram_approvals = TelegramTwoStepApprovalCoordinator(
            store=self.store,
            task_manager=self.task_manager,
            approval_manager=self.approval_manager,
            audit_manager=self.audit,
            allowed_workspaces=settings.resolved_workspaces(),
            callback_ttl_sec=settings.telegram_callback_ttl_sec,
            draft_lookup=lambda did: (
                self.email_provider.get_draft(did)  # type: ignore[attr-defined]
                if hasattr(self.email_provider, "get_draft")
                else None
            ),
        )
        self.telegram_mobile = TelegramMobileCommandCentre(
            settings=settings,
            store=self.store,
            audit=self.audit,
            daily_store=self.daily_store,
            scheduled_messaging=self.scheduled_messaging,
            approval_coordinator=self.telegram_approvals,
            submit_command_fn=lambda cmd: self.submit_command(cmd, execute=True, _source="telegram"),
            approve_fn=lambda aid, ok, actor, reason: self.approve_request(
                aid,
                approve=ok,
                actor_id=actor,
                actor_is_operator=True,
                reason=reason,
                resume=True,
            ),
            cancel_fn=lambda tid, actor: self.cancel_task(tid, actor_id=actor),
            get_task_fn=self.task_manager.get_task,
            list_tasks_fn=lambda limit: self.task_manager.list_tasks(limit=limit),
            list_tasks_filtered_fn=lambda limit, status=None: self.task_manager.list_tasks(
                limit=limit, status=status
            ),
            dashboard_state_fn=self.dashboard_state,
            operational_health_fn=self.operational_health,
            trigger_incoming_call_fn=self.trigger_incoming_call,
            transport=telegram_transport,
        )
        self.telegram_worker = TelegramPollingWorker(
            telegram_centre=self.telegram_mobile,
            poll_timeout_sec=settings.telegram_poll_timeout_sec,
            poll_interval_sec=settings.telegram_poll_interval_sec,
        )
        self.background_worker.set_reminder_callback(self._on_reminder_fired_notify)
        self.background_worker.set_cycle_callback(self._on_worker_cycle_notify)

    def _on_reminder_fired_notify(self, reminder: dict[str, Any]) -> None:
        self.telegram_mobile.enqueue_notification(
            event_type="scheduled_task_executed",
            severity="important",
            trace_id=reminder.get("last_trace_id"),
            dedup_key=f"rem_fired:{reminder.get('id')}:{reminder.get('last_fired_at_utc') or reminder.get('updated_at')}",
            message_text=(
                f"Reminder Fired: {reminder.get('title')}\n"
                f"Reminder ID: {reminder.get('id')}\n"
                f"Due (UTC): {reminder.get('remind_at_utc')}"
            ),
        )

    def _on_worker_cycle_notify(
        self, summary: dict[str, Any], scheduled_jobs: list[dict[str, Any]]
    ) -> None:
        if summary.get("error"):
            self.telegram_mobile.enqueue_notification(
                event_type="worker_problem",
                severity="critical",
                trace_id=summary.get("trace_id"),
                dedup_key=f"wrk_err:{summary.get('trace_id')}",
                message_text=f"Background Scheduler Error: {summary['error']}",
            )
        for job in scheduled_jobs:
            st = str(job.get("status") or "")
            if st == "sent":
                self.telegram_mobile.enqueue_notification(
                    event_type="scheduled_task_executed",
                    severity="important",
                    task_id=job.get("dispatch_task_id"),
                    trace_id=job.get("trace_id"),
                    dedup_key=f"sched_sent:{job.get('id')}",
                    message_text=(
                        f"Scheduled Message Sent to {job.get('conversation_id')}\n"
                        f"Job: {job.get('id')} | Trace: {job.get('trace_id')}"
                    ),
                )
            elif st in {"failed", "approval_required"}:
                self.telegram_mobile.enqueue_notification(
                    event_type="scheduled_task_failed",
                    severity="critical",
                    task_id=job.get("dispatch_task_id"),
                    trace_id=job.get("trace_id"),
                    dedup_key=f"sched_fail:{job.get('id')}:{st}:{job.get('attempt_count')}",
                    message_text=(
                        f"Scheduled Message Alert ({st}) for {job.get('conversation_id')}\n"
                        f"Job: {job.get('id')} | Reason: {job.get('last_error') or st}"
                    ),
                )

    def _notify_non_telegram_task_events(self, task: TaskRecord) -> None:
        if not self.telegram_mobile.enabled:
            return
        if task.status == TaskStatus.AWAITING_APPROVAL:
            chats = self.telegram_mobile.target_chat_ids()
            users = self.settings.telegram_allowed_user_ids
            if not chats or not users:
                return
            for apr in task.approvals:
                if apr.status == ApprovalStatus.PENDING:
                    sess = self.telegram_approvals.ensure_stage1_session(
                        apr, telegram_user_id=users[0], telegram_chat_id=chats[0]
                    )
                    text, markup = self.telegram_approvals.build_stage1_prompt(apr, sess)
                    self.telegram_mobile.enqueue_notification(
                        event_type="approval_requested",
                        severity="critical",
                        task_id=task.id,
                        approval_id=apr.id,
                        trace_id=task.trace_id,
                        dedup_key=f"apr_req:{apr.id}",
                        message_text=text,
                        reply_markup=markup,
                    )
        elif task.status in {TaskStatus.FAILED, TaskStatus.PARTIAL}:
            self.telegram_mobile.enqueue_notification(
                event_type="task_failed",
                severity="important",
                task_id=task.id,
                trace_id=task.trace_id,
                dedup_key=f"task_fail:{task.id}:{task.status.value}",
                message_text=self.telegram_mobile.format_task_summary(task),
            )
        elif task.status == TaskStatus.COMPLETED:
            self.telegram_mobile.enqueue_notification(
                event_type="task_completed",
                severity="info",
                task_id=task.id,
                trace_id=task.trace_id,
                dedup_key=f"task_ok:{task.id}",
                message_text=self.telegram_mobile.format_task_summary(task),
            )

    def trigger_incoming_call(
        self,
        caller: str,
        call_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Register a gated incoming phone call awaiting two-step operator approval with timeout."""
        clean_caller = caller.strip()
        if not clean_caller:
            raise ValueError("caller must be non-empty")
        cid = (call_id or f"call-{uuid4().hex[:8]}").strip()
        ttl = float(timeout_sec or self.settings.telegram_incoming_call_timeout_sec)
        step = PlannedStep(
            step_id=f"step-call-{uuid4().hex[:8]}",
            step_index=0,
            title=f"Answer incoming call from {clean_caller}",
            agent_id="voice-agent",
            tool_name="voice_answer_call",
            operation="answer_call",
            target_resource=cid,
            arguments={
                "call_id": cid,
                "caller": clean_caller,
                "disclosure_text": "Hello, this is the operator's AI assistant answering on their behalf.",
            },
            requires_approval=True,
            approval_reason="Answering an incoming call requires explicit two-step operator approval.",
        )
        plan = ExecutionPlan(
            plan_id=f"plan-call-{cid}",
            command_text=f"Incoming call from {clean_caller} ({cid})",
            intent_summary=f"Incoming call approval gate from {clean_caller}",
            selected_agent_id="voice-agent",
            steps=[step],
        )
        with self._exec_lock:
            task = self.task_manager.create_task(command_text=plan.command_text, plan=plan)
            digest_payload, _, ws_root, resolved_dest = self.orchestrator._resolve_step_paths_and_digest(
                tool_name=step.tool_name,
                operation=step.operation,
                target_resource=step.target_resource,
                arguments=step.arguments,
            )
            manifest = self.agent_registry.get("voice-agent")
            approval = self.approval_manager.create_request(
                task_id=task.id,
                step_id=step.step_id,
                action_type=step.operation,
                summary=step.title,
                preview_text=f"Incoming call from {clean_caller} (Call ID: {cid})\nTimeout: {ttl}s",
                payload=digest_payload,
                requested_by_agent="voice-agent",
                trace_id=task.trace_id,
                tool_name=step.tool_name,
                workspace=ws_root,
                destination=resolved_dest or cid,
                runtime_id=manifest.runtime_id if manifest else "runtime-voice-agent",
                executor_id="runtime-executor",
                expires_in_seconds=ttl,
            )
            self.task_manager.update_step(
                task.id, step.step_id, status=StepStatus.AWAITING_APPROVAL, requires_approval=True
            )
            task = self.task_manager.update_status(
                task.id,
                TaskStatus.AWAITING_APPROVAL,
                summary=f"Incoming call from {clean_caller} awaits two-step approval (timeout={ttl}s).",
            )
            self.audit.record(
                trace_id=task.trace_id,
                task_id=task.id,
                actor_id="voice-agent",
                event_type="INCOMING_CALL_RECEIVED",
                decision="AWAITING_APPROVAL",
                details={"call_id": cid, "caller": clean_caller, "timeout_sec": ttl},
            )
        return {"task": task, "approval": approval, "call_id": cid, "timeout_sec": ttl}

    def get_task_history(
        self,
        *,
        status: TaskStatus | str | None = None,
        limit: int = 20,
        include_audit: bool = False,
    ) -> list[dict[str, Any]]:
        """Read-only task history aggregator returning sanitized task, step, and optional audit records."""
        bounded_limit = max(1, min(int(limit), 100))
        tasks = self.task_manager.list_tasks(limit=bounded_limit, status=status)
        extra_secrets = self.settings.secret_values()
        items: list[dict[str, Any]] = []
        for task in tasks:
            entry: dict[str, Any] = {
                "id": task.id,
                "command_text": redact_data(task.command_text, extra_secrets=extra_secrets),
                "status": task.status.value,
                "selected_agent_id": task.selected_agent_id,
                "created_at": task.created_at,
                "updated_at": task.updated_at,
                "started_at": task.started_at,
                "completed_at": task.completed_at,
                "trace_id": task.trace_id,
                "summary": redact_data(task.summary, extra_secrets=extra_secrets)
                if task.summary is not None
                else None,
                "error_message": redact_data(task.error_message, extra_secrets=extra_secrets)
                if task.error_message is not None
                else None,
                "steps": [
                    {
                        "id": st.id,
                        "step_index": st.step_index,
                        "title": redact_data(st.title, extra_secrets=extra_secrets),
                        "status": st.status.value,
                        "agent_id": st.agent_id,
                        "tool_name": st.tool_name,
                        "operation": st.operation,
                        "target_resource": redact_data(
                            st.target_resource, extra_secrets=extra_secrets
                        )
                        if st.target_resource is not None
                        else None,
                        "error_message": redact_data(
                            st.error_message, extra_secrets=extra_secrets
                        )
                        if st.error_message is not None
                        else None,
                        "verification": redact_data(st.verification, extra_secrets=extra_secrets)
                        if st.verification is not None
                        else None,
                        "updated_at": st.updated_at,
                    }
                    for st in task.steps
                ],
            }
            if include_audit:
                events = self.audit.list_events(task_id=task.id, limit=50)
                entry["audit_events"] = [
                    redact_data(ev.model_dump(), extra_secrets=extra_secrets) for ev in events
                ]
            items.append(entry)
        return items

    def submit_command(
        self, command_text: str, *, execute: bool = True, _source: str = "api"
    ) -> TaskRecord:
        cleaned = command_text.strip()
        if not cleaned:
            raise ValueError("command_text must be non-empty")
        with self._exec_lock:
            plan = self.model_manager.plan_command(cleaned)
            task = self.task_manager.create_task(command_text=cleaned, plan=plan)
            result = self.orchestrator.run_task(task.id, execute=execute)
            if _source != "telegram":
                self._notify_non_telegram_task_events(result)
            return result

    def approve_request(
        self,
        approval_id: str,
        *,
        approve: bool,
        actor_id: str = "operator",
        actor_is_operator: bool = True,
        reason: str | None = None,
        resume: bool = True,
    ) -> tuple[ApprovalRequest, TaskRecord | None]:
        with self._exec_lock, self.store.execution_guard():
            original = self.store.get_approval(approval_id)
            if original is None:
                raise KeyError(f"Unknown approval request '{approval_id}'")
            if original.status != ApprovalStatus.PENDING:
                return original, self.task_manager.get_task(original.task_id)
            existing_task = self.task_manager.get_task(original.task_id)
            if existing_task and existing_task.status in (TaskStatus.COMPLETED, TaskStatus.CANCELLED):
                return original, existing_task

            decided = self.approval_manager.decide(
                approval_id,
                approve=approve,
                actor_id=actor_id,
                actor_is_operator=actor_is_operator,
                reason=reason,
            )
            sched_job = self.scheduled_messaging.on_approval_decision(decided, approve=approve)
            if sched_job is not None:
                if approve and resume and decided.status == ApprovalStatus.APPROVED and sched_job.get("status") == "scheduled":
                    sched_dt = datetime.fromisoformat(str(sched_job["scheduled_for_utc"]))
                    if sched_dt <= datetime.now(timezone.utc):
                        self.scheduled_messaging.dispatch_job_by_id(
                            str(sched_job["id"]), worker_id="operator-resume"
                        )
                task = self.task_manager.get_task(decided.task_id)
                return decided, task

            if resume and decided.status in (ApprovalStatus.APPROVED, ApprovalStatus.REJECTED):
                task = self.orchestrator.run_under_guard(decided.task_id, execute=True)
            else:
                task = self.task_manager.get_task(decided.task_id)
        return decided, task

    def edit_step(
        self,
        task_id: str,
        step_id: str,
        *,
        new_arguments: dict[str, Any],
        actor_id: str = "operator",
    ) -> TaskRecord:
        updated = self.task_manager.edit_step_arguments(
            task_id, step_id, new_arguments=new_arguments, actor_id=actor_id
        )
        self.scheduled_messaging.on_step_edited(task_id, step_id)
        return self.task_manager.get_task(task_id) or updated

    def schedule_message(
        self,
        *,
        conversation_id: str,
        text: str,
        scheduled_for: str | None = None,
        tz_name: str | None = None,
        idempotency_key: str | None = None,
        max_attempts: int | None = None,
        approval_ttl_seconds: float | None = None,
    ) -> dict[str, Any]:
        return self.scheduled_messaging.schedule_message(
            conversation_id=conversation_id,
            text=text,
            scheduled_for=scheduled_for,
            tz_name=tz_name,
            idempotency_key=idempotency_key,
            max_attempts=max_attempts,
            approval_ttl_seconds=approval_ttl_seconds,
        )

    def request_draft_send(self, draft_id: str) -> TaskRecord:
        """Create an approval-gated email_send task targeting a specific saved draft."""
        draft: dict[str, Any] | None = None
        if hasattr(self.email_provider, "get_draft"):
            draft = self.email_provider.get_draft(draft_id)  # type: ignore[attr-defined]
        elif hasattr(self.email_provider, "list_drafts"):
            draft = next(
                (d for d in self.email_provider.list_drafts() if str(d.get("id")) == draft_id),  # type: ignore[attr-defined]
                None,
            )
        if draft is None:
            raise KeyError(f"Unknown draft '{draft_id}'")
        if str(draft.get("status") or "").lower() == "sent":
            raise ValueError("Selected draft has already been sent")
        if hasattr(self.email_provider, "_get_sent_draft_receipt"):
            if self.email_provider._get_sent_draft_receipt(draft_id) is not None:  # type: ignore[attr-defined]
                raise ValueError("Selected draft has already been sent")

        raw_to = draft.get("to")
        to_list: list[str] = []
        if isinstance(raw_to, list):
            to_list = [str(x).strip() for x in raw_to if str(x).strip()]
        elif isinstance(draft.get("toRecipients"), list):
            to_list = [
                str((r.get("emailAddress") or {}).get("address") or "").strip()
                for r in draft["toRecipients"]
                if isinstance(r, dict)
            ]
            to_list = [x for x in to_list if x]

        subject_from_hdr = ""
        msg_obj = draft.get("message") if isinstance(draft.get("message"), dict) else {}
        hdrs = (msg_obj.get("payload") or {}).get("headers") if isinstance(msg_obj.get("payload"), dict) else None
        if isinstance(hdrs, list):
            for h in hdrs:
                if not isinstance(h, dict):
                    continue
                name = str(h.get("name") or "").lower()
                val = str(h.get("value") or "").strip()
                if name == "to" and val and not to_list:
                    to_list = [x.strip() for x in val.split(",") if x.strip()]
                elif name == "subject" and val:
                    subject_from_hdr = val

        if not to_list:
            if "to" in draft or "toRecipients" in draft:
                raise ValueError("Draft must have at least one recipient before requesting send")
            target_resource = f"draft:{draft_id}"
        else:
            target_resource = to_list[0]

        subject = str(draft.get("subject") or subject_from_hdr or "(No subject)")
        step = PlannedStep(
            step_id=f"step-send-draft-{uuid4().hex[:8]}",
            step_index=0,
            title=f"Send saved email draft '{subject}' to {', '.join(to_list) or draft_id}",
            agent_id="email-agent",
            tool_name="email_send",
            operation="send",
            target_resource=target_resource,
            arguments={"draft_id": draft_id, "to": to_list, "subject": subject},
            requires_approval=True,
            approval_reason="Sending an outbound email always requires operator approval.",
        )
        plan = ExecutionPlan(
            plan_id=f"plan-send-draft-{uuid4().hex[:8]}",
            command_text=f"Send email draft {draft_id} to {', '.join(to_list)}",
            intent_summary=f"Gated send of saved email draft {draft_id}",
            selected_agent_id="email-agent",
            steps=[step],
        )
        with self._exec_lock:
            task = self.task_manager.create_task(command_text=plan.command_text, plan=plan)
            return self.orchestrator.run_task(task.id, execute=True)

    def resume_task(self, task_id: str) -> TaskRecord:
        with self._exec_lock:
            task = self.task_manager.get_task(task_id)
            if task is None:
                raise KeyError(f"Unknown task '{task_id}'")
            if task.status in (TaskStatus.COMPLETED, TaskStatus.CANCELLED):
                return task
            return self.orchestrator.run_task(task_id, execute=True)

    def cancel_task(self, task_id: str, *, actor_id: str = "operator") -> TaskRecord:
        return self.task_manager.request_cancel(task_id, actor_id=actor_id)

    def reconcile_pending_outcomes(self) -> dict[str, Any]:
        """Flush queued ActionOutcomeRecords to SentinelAgent without re-executing steps."""
        pending = self.store.list_pending_outcomes()
        reconciled = 0
        failed = 0
        for row in pending:
            record = ActionOutcomeRecord.model_validate_json(row["payload_json"])
            ok, err = self.permission_manager.send_outcome_record(record)
            if ok:
                self.store.delete_pending_outcome(record.event_id)
                task = self.task_manager.get_task(row["task_id"])
                if task is not None:
                    for st in task.steps:
                        if st.id == row["step_id"]:
                            ver = dict(st.verification or {})
                            ver["outcome_reported"] = True
                            ver["outcome_reconciliation_pending"] = False
                            ver["outcome_reconciled"] = True
                            self.task_manager.update_step(
                                task.id,
                                st.id,
                                status=st.status,
                                verification=ver,
                            )
                    refreshed = self.task_manager.get_task(task.id)
                    if (
                        refreshed is not None
                        and refreshed.status == TaskStatus.PARTIAL
                        and all(s.status == StepStatus.COMPLETED for s in refreshed.steps)
                    ):
                        self.task_manager.update_status(
                            task.id,
                            TaskStatus.COMPLETED,
                            summary="Action verified locally and SentinelAgent outcome reconciled.",
                        )
                self.audit.record(
                    trace_id=record.trace_id,
                    task_id=record.task_id,
                    actor_id="command-centre",
                    event_type="OUTCOME_RECONCILED",
                    decision="RECORDED",
                    details={"event_id": record.event_id, "step_id": row["step_id"]},
                )
                reconciled += 1
            else:
                self.store.save_pending_outcome(
                    event_id=record.event_id,
                    task_id=row["task_id"],
                    step_id=row["step_id"],
                    trace_id=row["trace_id"],
                    payload_json=row["payload_json"],
                    last_error=err,
                )
                failed += 1
        return {
            "reconciled": reconciled,
            "failed": failed,
            "remaining": len(self.store.list_pending_outcomes()),
        }

    def dashboard_state(self) -> dict[str, Any]:
        try:
            sec_health = self.security_client.health().model_dump()
            sec_caps = self.security_client.capabilities().model_dump()
        except SecurityClientError as exc:
            sec_health = {"healthy": False, "service": "sentinelagent", "error": str(exc)}
            sec_caps = {"supports_v1_actions": False, "enforcement_ready": False}

        pending_outcomes = self.store.list_pending_outcomes()
        email_error: str | None = None
        drafts_error: str | None = None
        msg_error: str | None = None
        try:
            email_msgs = self.email_provider.list_messages(limit=25)
        except Exception as exc:
            email_msgs = []
            email_error = f"{type(exc).__name__}: {exc}"
        try:
            email_drafts = (
                self.email_provider.list_drafts() if hasattr(self.email_provider, "list_drafts") else []
            )
        except Exception as exc:
            email_drafts = []
            drafts_error = f"{type(exc).__name__}: {exc}"
        try:
            msg_convs = self.messaging_provider.list_conversations()
        except Exception as exc:
            msg_convs = []
            msg_error = f"{type(exc).__name__}: {exc}"

        email_status = self.email_provider.status()
        msg_status = self.messaging_provider.status()
        tg_mobile_status = self.telegram_mobile.status()
        worker_status = self.background_worker.status()
        voice_tel = self.voice_service.telephony.status()

        agents_payload = [
            self._serialize_agent_state(
                m,
                sec_health=sec_health,
                email_status=email_status,
                email_error=email_error,
                msg_status=msg_status,
                msg_error=msg_error,
            )
            for m in self.agent_registry.list_all()
        ]

        daily_tasks = self.daily_store.list_tasks()
        daily_reminders = self.daily_store.list_reminders()
        daily_events = self.daily_store.list_events()
        knowledge_docs = self.knowledge_store.list_documents()
        voice_history = self.voice_service.list_interactions(limit=20)
        all_approvals = self.store.list_approvals()
        return {
            "service": "sentinel-personal-ai",
            "version": "0.2.0",
            "environment": self.settings.environment,
            "timezone": self.settings.timezone,
            "workspaces": [str(p) for p in self.settings.resolved_workspaces()],
            "allowed_apps": list(self.settings.allowed_apps),
            "integrations": {
                "sentinelagent": {
                    "mode": self.settings.security_mode,
                    "health": sec_health,
                    "capabilities": sec_caps,
                },
                "model": self.model_manager.health(),
                "email": email_status,
                "messaging": msg_status,
                "telegram_mobile": tg_mobile_status,
                "voice": {
                    "stt_provider": self.voice_service.stt.provider_id,
                    "tts_provider": self.voice_service.tts.provider_id,
                    "telephony": voice_tel,
                },
                "scheduler_worker": worker_status,
            },
            "provider_connections": self.store.list_provider_connections(),
            "agents": agents_payload,
            "tools": [t.model_dump() for t in self.tool_registry.list_all()],
            "tasks": [t.model_dump() for t in self.task_manager.list_tasks(limit=30)],
            "pending_approvals": [
                a.model_dump() for a in all_approvals if a.status == ApprovalStatus.PENDING
            ],
            "recent_approvals": [
                a.model_dump() for a in all_approvals[:25] if a.status != ApprovalStatus.PENDING
            ],
            "pending_outcomes_count": len(pending_outcomes),
            "email": {
                "messages": email_msgs,
                "drafts": email_drafts,
                "error": email_error,
                "drafts_error": drafts_error,
            },
            "messaging": {
                "conversations": msg_convs,
                "scheduled_messages": self.scheduled_messaging.list_jobs(),
                "error": msg_error,
            },
            "daily": {
                "tasks": daily_tasks,
                "reminders": daily_reminders,
                "events": daily_events,
            },
            "knowledge": {"documents": knowledge_docs},
            "voice": {"interactions": voice_history},
            "audit_events": [e.model_dump() for e in self.audit.list_events(limit=50)],
        }

    def _serialize_agent_state(
        self,
        manifest: AgentManifest,
        *,
        sec_health: dict[str, Any],
        email_status: dict[str, Any],
        email_error: str | None,
        msg_status: dict[str, Any],
        msg_error: str | None,
    ) -> dict[str, Any]:
        payload = manifest.model_dump()
        availability = "available"
        health_detail = "Ready"
        if manifest.status == AgentStatus.DISABLED:
            availability = "disabled"
            health_detail = "Disabled by operator"
        elif manifest.status in (AgentStatus.QUARANTINED, AgentStatus.SUSPICIOUS):
            availability = "unhealthy"
            health_detail = f"Agent status is {manifest.status.value}"
        elif not manifest.implemented or manifest.status != AgentStatus.ACTIVE:
            availability = "unavailable"
            health_detail = "Not implemented or inactive"
        elif not sec_health.get("healthy"):
            availability = "unhealthy"
            health_detail = "SentinelAgent unavailable (protected actions fail-closed)"
        elif manifest.logical_id == "email-agent":
            if email_error:
                availability = "unhealthy"
                health_detail = f"Email connector error: {email_error}"
            elif self.settings.email_provider != "mock" and not email_status.get("authenticated"):
                availability = "unavailable"
                health_detail = f"Email provider '{self.settings.email_provider}' awaiting OAuth authentication"
        elif manifest.logical_id == "messaging-agent":
            if msg_error:
                availability = "unhealthy"
                health_detail = f"Messaging connector error: {msg_error}"
            elif self.settings.messaging_provider != "mock" and not msg_status.get("configured"):
                availability = "unavailable"
                health_detail = f"Messaging provider '{self.settings.messaging_provider}' credentials not configured"
        payload["availability"] = availability
        payload["health_detail"] = health_detail
        return payload

    def operational_health(self) -> dict[str, Any]:
        """Classify operational readiness across {healthy, degraded, unavailable, failed}."""
        db_diag: dict[str, Any]
        try:
            db_diag = self.store.integrity_check()
            db_ok = bool(db_diag.get("ok"))
        except Exception as exc:
            db_diag = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            db_ok = False

        if not db_ok:
            return {
                "status": "failed",
                "worker_status": "unknown",
                "components": {
                    "database": db_diag,
                    "sentinelagent": {"healthy": False, "state": "unknown"},
                    "worker": {"status": "unknown"},
                    "pending_outcomes": {"count": -1},
                },
            }

        try:
            worker_state = self.background_worker.status()
        except Exception as exc:
            worker_state = {"status": "failed", "last_error": f"{type(exc).__name__}: {exc}", "enabled": True}

        pending_count = len(self.store.list_pending_outcomes())

        if self.settings.security_mode == "http":
            try:
                sec_health = self.security_client.health().model_dump()
            except SecurityClientError as exc:
                sec_health = {"healthy": False, "service": "sentinelagent", "error": str(exc)}
            sec_ok = bool(sec_health.get("healthy"))
        else:
            sec_health = {"healthy": True, "service": "sentinelagent-mock", "mode": "mock"}
            sec_ok = True

        worker_status = str(worker_state.get("status") or "stopped")
        tg_status = self.telegram_mobile.status()
        tg_cfg_err = tg_status.get("configuration_error")
        tg_state_label = str(tg_status.get("status") or "disabled")
        tg_degraded = bool(
            self.telegram_mobile.enabled
            and (tg_cfg_err or tg_state_label in {"misconfigured", "degraded"})
        )
        if not sec_ok:
            overall = "unavailable"
        elif (
            worker_state.get("last_error")
            or worker_status in {"degraded", "failed"}
            or (worker_state.get("enabled") and worker_status != "running")
            or pending_count > 0
            or tg_degraded
        ):
            overall = "degraded"
        else:
            overall = "healthy"

        return {
            "status": overall,
            "worker_status": worker_status,
            "components": {
                "database": {
                    "state": "healthy",
                    "journal_mode": db_diag.get("journal_mode"),
                    "migrations_count": len(db_diag.get("migrations_applied") or []),
                },
                "sentinelagent": {
                    "state": "healthy" if sec_ok else "unavailable",
                    "mode": self.settings.security_mode,
                    **sec_health,
                },
                "worker": {
                    "state": worker_status,
                    "enabled": bool(worker_state.get("enabled")),
                    "last_tick_at": worker_state.get("last_tick_at"),
                    "last_error": worker_state.get("last_error"),
                },
                "telegram": {
                    "state": tg_state_label,
                    "enabled": bool(tg_status.get("enabled")),
                    "polling_enabled": bool(tg_status.get("polling_enabled")),
                    "configured": bool(tg_status.get("configured")),
                    "configuration_error": tg_cfg_err,
                },
                "pending_outcomes": {"count": pending_count},
            },
        }

    def close(self) -> None:
        self.telegram_worker.request_stop_and_wait()
        self.background_worker.request_stop_and_wait()
        self.telegram_mobile.close()
        self.model_manager.close()
        if hasattr(self.email_provider, "close"):
            self.email_provider.close()  # type: ignore[attr-defined]
        if hasattr(self.messaging_provider, "close"):
            self.messaging_provider.close()  # type: ignore[attr-defined]
        if self._owns_security_client:
            self.security_client.close()
        self.store.close()

"""LangGraph-based task orchestration workflow separating planning, approval gates, execution, and verification."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from personal_ai.agents.base.agent import BaseAgent
from personal_ai.core.agent_registry.registry import AgentRegistry
from personal_ai.core.approvals.manager import ApprovalManager
from personal_ai.core.audit.manager import AuditManager
from personal_ai.core.model_manager.manager import ModelManager
from personal_ai.core.permissions.manager import PermissionManager
from personal_ai.core.task_manager.manager import TaskManager
from personal_ai.core.tool_registry.registry import ToolRegistry
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.integrations.computer.executor import (
    WorkspaceBoundaryError,
    resolve_step_paths_and_digest,
)
from personal_ai.integrations.llm.providers import (
    is_greeting_text,
    is_workspace_list_request,
)
from personal_ai.schemas.security import OutcomeStatus
from personal_ai.schemas.tasks import (
    ApprovalStatus,
    PlannedStep,
    StepStatus,
    TaskRecord,
    TaskStatus,
)

_TASK_HISTORY_QUERY_RE = re.compile(
    r"\b(?:failed\s+tasks?|recent\s+tasks?|task\s+history|why\s+did\b.*\btask\b.*\bfail)\b",
    re.IGNORECASE,
)


class _OrchestrationState(TypedDict, total=False):
    task_id: str
    execute: bool
    delegation_ok: bool
    halted_reason: str | None
    awaiting_approval: bool
    cancelled: bool
    failed: bool


class LangGraphTaskOrchestrator:
    """Executes multi-step personal assistant plans via LangGraph with strict SentinelAgent mediation."""

    def __init__(
        self,
        *,
        store: SQLiteStore,
        task_manager: TaskManager,
        agent_registry: AgentRegistry,
        tool_registry: ToolRegistry,
        permission_manager: PermissionManager,
        approval_manager: ApprovalManager,
        audit_manager: AuditManager,
        model_manager: ModelManager,
        agents: dict[str, BaseAgent],
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self._store = store
        self._tasks = task_manager
        self._agent_registry = agent_registry
        self._tool_registry = tool_registry
        self._permissions = permission_manager
        self._approvals = approval_manager
        self._audit = audit_manager
        self._models = model_manager
        self._agents = agents
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)
        self._graph = self._build_graph()

    def _build_graph(self):
        builder = StateGraph(_OrchestrationState)
        builder.add_node("mediate_delegation", self._node_mediate_delegation)
        builder.add_node("prepare_approvals", self._node_prepare_approvals)
        builder.add_node("execute_steps", self._node_execute_steps)
        builder.add_node("summarize", self._node_summarize)

        builder.add_edge(START, "mediate_delegation")
        builder.add_conditional_edges(
            "mediate_delegation",
            self._after_delegation,
            {"prepare": "prepare_approvals", "summarize": "summarize"},
        )
        builder.add_conditional_edges(
            "prepare_approvals",
            self._after_prepare,
            {"execute": "execute_steps", "summarize": "summarize"},
        )
        builder.add_edge("execute_steps", "summarize")
        builder.add_edge("summarize", END)
        return builder.compile()

    def _after_delegation(self, state: _OrchestrationState) -> str:
        if not state.get("execute", True):
            return "summarize"
        if not state.get("delegation_ok", False):
            return "summarize"
        return "prepare"

    def _after_prepare(self, state: _OrchestrationState) -> str:
        if state.get("cancelled") or state.get("awaiting_approval") or state.get("failed"):
            return "summarize"
        return "execute"

    def validate_intent_fulfillment(self, task: TaskRecord) -> tuple[bool, str | None]:
        """Verify deterministically that a planned/executed operation matches the requested intent."""
        plan = task.plan
        if plan is not None:
            if plan.routing_mode in {"unmatched", "greeting"} or not plan.matched_intent:
                reason = plan.unmatched_reason or (
                    f"Request did not match a supported capability (routing_mode={plan.routing_mode})."
                )
                return False, reason

        if not task.steps:
            return False, "No executable steps were planned for the requested command."

        effective_text = (plan.command_text if plan and plan.command_text else task.command_text).strip()
        is_history_query = bool(_TASK_HISTORY_QUERY_RE.search(effective_text))

        for step in task.steps:
            if self._tool_registry.get(step.tool_name) is None:
                return False, (
                    f"Intent validation failed: unknown tool '{step.tool_name}' cannot fulfill request."
                )
            if step.tool_name == "list_workspace":
                # Allow list_workspace only when the prompt actually asks about workspace/files/folders.
                if is_history_query or is_greeting_text(effective_text) or not is_workspace_list_request(
                    effective_text
                ):
                    return False, (
                        "Intent validation failed: 'computer-agent/list_workspace' does not fulfill "
                        "a non-workspace request."
                    )
            if is_history_query:
                return False, (
                    f"Intent validation failed: '{step.agent_id}/{step.tool_name}' does not query "
                    "read-only task history."
                )

        return True, None

    def _resolve_step_paths_and_digest(
        self,
        *,
        tool_name: str,
        operation: str,
        target_resource: str | None,
        arguments: dict,
    ) -> tuple[dict, str, str | None, str | None]:
        return resolve_step_paths_and_digest(
            tool_name=tool_name,
            operation=operation,
            target_resource=target_resource,
            arguments=arguments,
            allowed_workspaces=self._allowed_workspaces,
        )

    @staticmethod
    def _has_template_placeholders(obj: Any) -> bool:
        if isinstance(obj, str):
            return "{{" in obj and "}}" in obj
        if isinstance(obj, dict):
            return any(LangGraphTaskOrchestrator._has_template_placeholders(v) for v in obj.values())
        if isinstance(obj, list):
            return any(LangGraphTaskOrchestrator._has_template_placeholders(v) for v in obj)
        return False

    @staticmethod
    def _lookup_dotted(data: Any, path_expr: str) -> Any:
        cur = data
        for part in path_expr.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                return None
        return cur

    @classmethod
    def _interpolate_value(
        cls,
        val: Any,
        *,
        outputs_by_step: dict[str, dict[str, Any]],
        last_output: dict[str, Any] | None,
    ) -> Any:
        if isinstance(val, dict):
            return {
                k: cls._interpolate_value(v, outputs_by_step=outputs_by_step, last_output=last_output)
                for k, v in val.items()
            }
        if isinstance(val, list):
            return [
                cls._interpolate_value(v, outputs_by_step=outputs_by_step, last_output=last_output)
                for v in val
            ]
        if not isinstance(val, str):
            return val

        def repl(match: re.Match[str]) -> str:
            expr = match.group(1).strip()
            resolved: Any = None
            if expr.startswith("prev."):
                resolved = cls._lookup_dotted(last_output or {}, expr[5:])
            elif expr.startswith("step:"):
                rest = expr[5:]
                if "." in rest:
                    sid, field_path = rest.split(".", 1)
                    resolved = cls._lookup_dotted(outputs_by_step.get(sid, {}), field_path)
            if resolved is None:
                return match.group(0)
            if isinstance(resolved, (dict, list)):
                return json.dumps(resolved)
            return str(resolved)

        return re.sub(r"\{\{\s*([^}]+)\s*\}\}", repl, val)

    def run_task(self, task_id: str, *, execute: bool = True) -> TaskRecord:
        with self._store.execution_guard():
            return self.run_under_guard(task_id, execute=execute)

    def run_under_guard(self, task_id: str, *, execute: bool) -> TaskRecord:
        task = self._tasks.get_task(task_id)
        if task and task.status in (TaskStatus.COMPLETED, TaskStatus.CANCELLED):
            return task
        self._graph.invoke({"task_id": task_id, "execute": execute})
        task = self._tasks.get_task(task_id)
        if task is None:
            raise KeyError(f"Task '{task_id}' disappeared")
        return task

    def _node_mediate_delegation(self, state: _OrchestrationState) -> _OrchestrationState:
        task_id = state["task_id"]
        task = self._tasks.get_task(task_id)
        if task is None:
            return {"delegation_ok": False, "halted_reason": "task_not_found"}
        if task.cancel_requested or task.status == TaskStatus.CANCELLED:
            return {"delegation_ok": False, "cancelled": True, "halted_reason": "cancelled"}

        intent_ok, intent_reason = self.validate_intent_fulfillment(task)
        if not intent_ok:
            reason = intent_reason or "Request did not match any supported agent operation."
            self._audit.record(
                trace_id=task.trace_id,
                task_id=task.id,
                actor_id="orchestrator",
                event_type="TASK_INTENT_UNMATCHED",
                decision="DENY",
                details={
                    "reason": reason,
                    "routing_mode": task.plan.routing_mode if task.plan else None,
                    "tools": [s.tool_name for s in task.steps],
                },
            )
            self._tasks.update_status(
                task_id,
                TaskStatus.FAILED,
                summary=f"Request not fulfilled: {reason}",
                error_message=reason,
                completed=True,
            )
            return {"delegation_ok": False, "failed": True, "halted_reason": reason}

        if not state.get("execute", True):
            return {"delegation_ok": True}

        agent_ids: list[str] = []
        for candidate in [task.selected_agent_id, *(s.agent_id for s in task.steps)]:
            if candidate and candidate not in agent_ids:
                agent_ids.append(candidate)

        for target_agent_id in agent_ids:
            ok, reason = self._permissions.mediate_delegation(
                target_agent_id=target_agent_id,
                task_id=task.id,
                trace_id=task.trace_id,
                command_summary=task.command_text[:120],
            )
            if not ok:
                self._tasks.update_status(
                    task_id,
                    TaskStatus.FAILED,
                    error_message=reason,
                    completed=True,
                )
                return {"delegation_ok": False, "halted_reason": reason}
        return {"delegation_ok": True}

    def _node_prepare_approvals(self, state: _OrchestrationState) -> _OrchestrationState:
        task_id = state["task_id"]
        task = self._tasks.get_task(task_id)
        if task is None:
            return {"halted_reason": "task_not_found"}
        if task.cancel_requested:
            return {"cancelled": True}

        step_status_map = {s.id: s.status for s in task.steps}
        for step_rec in task.steps:
            if step_rec.status in (StepStatus.COMPLETED, StepStatus.SKIPPED, StepStatus.CANCELLED):
                continue
            if any(step_status_map.get(dep) != StepStatus.COMPLETED for dep in step_rec.depends_on):
                break
            if self._has_template_placeholders(step_rec.arguments) or self._has_template_placeholders(
                step_rec.target_resource
            ):
                break
            tool_def = self._tool_registry.get(step_rec.tool_name)
            needs_approval = bool(
                step_rec.requires_approval or (tool_def and tool_def.requires_approval_by_default)
            )
            if not needs_approval:
                continue

            try:
                digest_payload, digest, ws_root, resolved_dest = self._resolve_step_paths_and_digest(
                    tool_name=step_rec.tool_name,
                    operation=step_rec.operation,
                    target_resource=step_rec.target_resource,
                    arguments=step_rec.arguments,
                )
            except WorkspaceBoundaryError as exc:
                self._tasks.update_step(
                    task.id,
                    step_rec.id,
                    status=StepStatus.FAILED,
                    error_message=f"Workspace boundary blocked: {exc}",
                )
                self._tasks.update_status(
                    task.id,
                    TaskStatus.FAILED,
                    error_message=f"Workspace boundary blocked: {exc}",
                    completed=True,
                )
                return {"failed": True, "halted_reason": str(exc)}

            idem_key = f"{task.id}:{step_rec.id}:{digest}"
            existing_receipt = self._store.get_receipt(idem_key)
            if existing_receipt and existing_receipt["status"] == "succeeded":
                continue

            if (
                step_rec.tool_name == "create_directory"
                and resolved_dest is not None
                and not step_rec.arguments.get("exist_ok", False)
                and Path(resolved_dest).exists()
            ):
                msg = f"Destination already exists: {resolved_dest}"
                self._tasks.update_step(
                    task.id, step_rec.id, status=StepStatus.FAILED, error_message=msg
                )
                self._tasks.update_status(
                    task.id, TaskStatus.FAILED, error_message=msg, completed=True
                )
                return {"failed": True, "halted_reason": msg}

            valid = self._approvals.verify_valid_approval(
                task_id=task.id,
                step_id=step_rec.id,
                expected_digest=digest,
            )
            if valid is not None:
                continue

            # Check if there is an already rejected approval for this step
            rejected = any(
                a.step_id == step_rec.id and a.status == ApprovalStatus.REJECTED
                for a in task.approvals
            )
            if rejected:
                self._tasks.update_step(
                    task.id,
                    step_rec.id,
                    status=StepStatus.CANCELLED,
                    error_message="Operator rejected approval",
                )
                self._tasks.update_status(
                    task.id,
                    TaskStatus.CANCELLED,
                    error_message="Operator rejected protected action",
                    completed=True,
                )
                return {"cancelled": True, "halted_reason": "approval_rejected"}

            step_agent_id = step_rec.agent_id or task.selected_agent_id
            preview_lines = [
                f"Trace ID: {task.trace_id}",
                f"Agent: {step_agent_id}",
                f"Tool: {step_rec.tool_name} ({step_rec.operation})",
            ]
            if ws_root is not None:
                preview_lines.append(f"Authorized Workspace: {ws_root}")
            if resolved_dest is not None:
                preview_lines.append(f"Resolved Destination: {resolved_dest}")
            preview_lines.append(f"Target Arg: {step_rec.target_resource or '-'}")
            preview_lines.append(f"Arguments: {json.dumps(step_rec.arguments, sort_keys=True)}")
            step_manifest = self._agent_registry.get(step_agent_id)
            self._approvals.create_request(
                task_id=task.id,
                step_id=step_rec.id,
                action_type=step_rec.operation,
                summary=step_rec.title,
                preview_text="\n".join(preview_lines),
                payload=digest_payload,
                requested_by_agent=step_agent_id,
                trace_id=task.trace_id,
                tool_name=step_rec.tool_name,
                workspace=ws_root,
                destination=resolved_dest or step_rec.target_resource,
                runtime_id=step_manifest.runtime_id if step_manifest else None,
                executor_id="runtime-executor",
            )

            self._tasks.update_step(
                task.id,
                step_rec.id,
                status=StepStatus.AWAITING_APPROVAL,
                requires_approval=True,
            )
            dest_note = f" -> {resolved_dest}" if resolved_dest else ""
            self._tasks.update_status(
                task.id,
                TaskStatus.AWAITING_APPROVAL,
                summary=f"Waiting for operator approval on step '{step_rec.title}'{dest_note}.",
            )
            return {"awaiting_approval": True}

        return {"awaiting_approval": False}

    def _node_execute_steps(self, state: _OrchestrationState) -> _OrchestrationState:
        task_id = state["task_id"]
        task = self._tasks.get_task(task_id)
        if task is None:
            return {"halted_reason": "task_not_found"}

        self._tasks.update_status(task.id, TaskStatus.RUNNING, started=True)

        outputs_by_step: dict[str, dict[str, Any]] = {
            s.id: dict(s.output)
            for s in task.steps
            if s.status == StepStatus.COMPLETED and isinstance(s.output, dict)
        }
        last_output: dict[str, Any] | None = None
        for s in task.steps:
            if s.status == StepStatus.COMPLETED and isinstance(s.output, dict):
                last_output = dict(s.output)

        for step_rec in task.steps:
            latest_task = self._tasks.get_task(task.id)
            if latest_task is None or latest_task.cancel_requested:
                self._tasks.update_status(task.id, TaskStatus.CANCELLED, completed=True)
                return {"cancelled": True}

            if step_rec.status == StepStatus.COMPLETED:
                continue

            step_agent_id = step_rec.agent_id or task.selected_agent_id
            agent = self._agents.get(step_agent_id)
            manifest = self._agent_registry.get(step_agent_id)
            if (
                agent is None
                or manifest is None
                or not self._agent_registry.is_executable(step_agent_id)
            ):
                msg = f"Step agent '{step_agent_id}' is not executable or disabled"
                self._tasks.update_step(
                    task.id, step_rec.id, status=StepStatus.FAILED, error_message=msg
                )
                self._tasks.update_status(
                    task.id, TaskStatus.FAILED, error_message=msg, completed=True
                )
                return {"halted_reason": "agent_not_executable"}

            resolved_args = self._interpolate_value(
                step_rec.arguments,
                outputs_by_step=outputs_by_step,
                last_output=last_output,
            )
            resolved_target = self._interpolate_value(
                step_rec.target_resource,
                outputs_by_step=outputs_by_step,
                last_output=last_output,
            )
            if resolved_args != step_rec.arguments or resolved_target != step_rec.target_resource:
                self._tasks.update_step(
                    task.id,
                    step_rec.id,
                    status=step_rec.status,
                    arguments=resolved_args,
                    target_resource=resolved_target,
                )

            planned = PlannedStep(
                step_id=step_rec.id,
                step_index=step_rec.step_index,
                title=step_rec.title,
                agent_id=step_agent_id,
                tool_name=step_rec.tool_name,
                operation=step_rec.operation,
                target_resource=resolved_target,
                arguments=resolved_args,
                requires_approval=step_rec.requires_approval,
                depends_on=list(step_rec.depends_on),
            )

            try:
                digest_payload, arg_digest, ws_root, resolved_dest = self._resolve_step_paths_and_digest(
                    tool_name=planned.tool_name,
                    operation=planned.operation,
                    target_resource=planned.target_resource,
                    arguments=planned.arguments,
                )
            except WorkspaceBoundaryError as exc:
                self._tasks.update_step(
                    task.id,
                    planned.step_id,
                    status=StepStatus.FAILED,
                    error_message=f"Workspace boundary blocked: {exc}",
                )
                self._tasks.update_status(
                    task.id,
                    TaskStatus.FAILED,
                    error_message=f"Workspace boundary blocked: {exc}",
                    completed=True,
                )
                return {"halted_reason": str(exc)}

            idem_key = f"{task.id}:{planned.step_id}:{arg_digest}"
            existing_receipt = self._store.get_receipt(idem_key)
            if existing_receipt and existing_receipt["status"] == "succeeded":
                outputs_by_step[planned.step_id] = dict(existing_receipt["receipt"])
                last_output = dict(existing_receipt["receipt"])
                self._tasks.update_step(
                    task.id,
                    planned.step_id,
                    status=StepStatus.COMPLETED,
                    output=existing_receipt["receipt"],
                    verification={"idempotent_replay": True},
                )
                continue

            perm = self._permissions.authorize_step(
                task_id=task.id,
                trace_id=task.trace_id,
                step=planned,
                workspace=ws_root,
                destination=resolved_dest,
            )
            if perm.requires_approval:
                preview_lines = [
                    f"Trace ID: {task.trace_id}",
                    f"Agent: {step_agent_id}",
                    f"Tool: {planned.tool_name} ({planned.operation})",
                ]
                if ws_root is not None:
                    preview_lines.append(f"Authorized Workspace: {ws_root}")
                if resolved_dest is not None:
                    preview_lines.append(f"Resolved Destination: {resolved_dest}")
                preview_lines.append(f"Target Arg: {planned.target_resource or '-'}")
                preview_lines.append(f"Arguments: {json.dumps(planned.arguments, sort_keys=True)}")
                self._approvals.create_request(
                    task_id=task.id,
                    step_id=planned.step_id,
                    action_type=planned.operation,
                    summary=planned.title,
                    preview_text="\n".join(preview_lines),
                    payload=digest_payload,
                    requested_by_agent=step_agent_id,
                    trace_id=task.trace_id,
                    tool_name=planned.tool_name,
                    workspace=ws_root,
                    destination=resolved_dest or planned.target_resource,
                    runtime_id=manifest.runtime_id,
                    executor_id="runtime-executor",
                )
                self._tasks.update_step(task.id, planned.step_id, status=StepStatus.AWAITING_APPROVAL, requires_approval=True)
                self._tasks.update_status(
                    task.id,
                    TaskStatus.AWAITING_APPROVAL,
                    summary=f"SentinelAgent policy requires approval for '{planned.title}'.",
                )
                return {"awaiting_approval": True}

            if not perm.allowed:
                self._tasks.update_step(
                    task.id,
                    planned.step_id,
                    status=StepStatus.FAILED,
                    error_message=perm.reason,
                )
                self._permissions.record_outcome(
                    task_id=task.id,
                    trace_id=task.trace_id,
                    runtime_id=manifest.runtime_id,
                    tool_id=planned.tool_name,
                    decision_or_grant_id=None,
                    outcome=OutcomeStatus.FAILED,
                    duration_ms=0,
                    error_class="PermissionDenied",
                )
                self._tasks.update_status(
                    task.id,
                    TaskStatus.FAILED,
                    error_message=f"Step '{planned.title}' denied: {perm.reason}",
                    completed=True,
                )
                return {"halted_reason": perm.reason}

            self._tasks.update_step(task.id, planned.step_id, status=StepStatus.RUNNING)
            tool_def = self._tool_registry.get(planned.tool_name)
            timeout_sec = tool_def.timeout_sec if tool_def else 20.0

            result = agent.execute_step(
                planned,
                grant=perm.grant,
                redeem_fn=lambda g, digest, workspace=None, destination=None: self._permissions.redeem_grant(
                    grant=g,
                    actual_argument_digest=digest,
                    workspace=workspace,
                    destination=destination,
                ),
                timeout_sec=timeout_sec,
            )

            grant_id = perm.grant.grant_id if perm.grant else None
            if result.success and result.verified:
                outputs_by_step[planned.step_id] = dict(result.output)
                last_output = dict(result.output)
                self._store.save_receipt(
                    idempotency_key=idem_key,
                    task_id=task.id,
                    step_id=planned.step_id,
                    tool_name=planned.tool_name,
                    canonical_digest=arg_digest,
                    grant_id=grant_id,
                    status="succeeded",
                    receipt=result.output,
                )
                outcome_ok, outcome_rec, outcome_err = self._permissions.record_outcome(
                    task_id=task.id,
                    trace_id=task.trace_id,
                    runtime_id=manifest.runtime_id,
                    tool_id=planned.tool_name,
                    decision_or_grant_id=grant_id,
                    outcome=OutcomeStatus.SUCCEEDED,
                    duration_ms=result.duration_ms,
                )
                verification_info = dict(result.verification_detail)
                verification_info["outcome_reported"] = outcome_ok
                if not outcome_ok:
                    verification_info["outcome_reconciliation_pending"] = True
                    self._store.save_pending_outcome(
                        event_id=outcome_rec.event_id,
                        task_id=task.id,
                        step_id=planned.step_id,
                        trace_id=task.trace_id,
                        payload_json=outcome_rec.model_dump_json(),
                        last_error=outcome_err,
                    )
                self._tasks.update_step(
                    task.id,
                    planned.step_id,
                    status=StepStatus.COMPLETED,
                    output=result.output,
                    verification=verification_info,
                )
                if not outcome_ok:
                    self._tasks.update_status(
                        task.id,
                        TaskStatus.PARTIAL,
                        summary=(
                            f"Action succeeded locally ({resolved_dest or planned.target_resource}), "
                            "but SentinelAgent outcome reporting failed and awaits reconciliation."
                        ),
                        completed=True,
                    )
                    return {"halted_reason": "outcome_report_pending"}
            else:
                self._store.save_receipt(
                    idempotency_key=idem_key,
                    task_id=task.id,
                    step_id=planned.step_id,
                    tool_name=planned.tool_name,
                    canonical_digest=arg_digest,
                    grant_id=grant_id,
                    status="failed",
                    receipt={"error": result.error_message},
                )
                self._tasks.update_step(
                    task.id,
                    planned.step_id,
                    status=StepStatus.FAILED,
                    output=result.output,
                    verification=result.verification_detail,
                    error_message=result.error_message or "Verification failed",
                )
                self._permissions.record_outcome(
                    task_id=task.id,
                    trace_id=task.trace_id,
                    runtime_id=manifest.runtime_id,
                    tool_id=planned.tool_name,
                    decision_or_grant_id=grant_id,
                    outcome=OutcomeStatus.FAILED,
                    duration_ms=result.duration_ms,
                    error_class="ExecutionFailed",
                )
                # Stop remaining steps on failure, distinguishing PARTIAL vs FAILED
                completed_before = any(
                    s.status == StepStatus.COMPLETED
                    for s in (self._tasks.get_task(task.id).steps if self._tasks.get_task(task.id) else [])
                )
                self._tasks.update_status(
                    task.id,
                    TaskStatus.PARTIAL if completed_before else TaskStatus.FAILED,
                    error_message=result.error_message or f"Step '{planned.title}' failed",
                    completed=True,
                )
                return {"halted_reason": result.error_message}

        return {"halted_reason": None}

    def _node_summarize(self, state: _OrchestrationState) -> _OrchestrationState:
        task_id = state["task_id"]
        task = self._tasks.get_task(task_id)
        if task is None:
            return state
        if not state.get("execute", True):
            return state
        if task.status in (
            TaskStatus.AWAITING_APPROVAL,
            TaskStatus.CANCELLED,
            TaskStatus.FAILED,
            TaskStatus.PARTIAL,
        ):
            return state

        all_done = all(s.status == StepStatus.COMPLETED for s in task.steps)
        intent_ok, intent_reason = self.validate_intent_fulfillment(task)
        if all_done and not intent_ok:
            reason = intent_reason or "Executed steps did not fulfill the user's requested intent."
            summary = f"Step execution succeeded, but request intent was not fulfilled: {reason}"
            self._tasks.update_status(
                task.id,
                TaskStatus.FAILED,
                summary=summary,
                error_message=reason,
                completed=True,
            )
            self._audit.record(
                trace_id=task.trace_id,
                task_id=task.id,
                actor_id="orchestrator",
                event_type="TASK_INTENT_MISMATCH",
                decision="FAILED",
                details={"reason": reason, "tools": [s.tool_name for s in task.steps]},
            )
            return state

        summary = self._models.summarize(
            task.command_text,
            [
                {"title": s.title, "status": s.status.value, "tool": s.tool_name}
                for s in task.steps
            ],
        )
        final_status = TaskStatus.COMPLETED if (all_done and intent_ok) else TaskStatus.PARTIAL
        self._tasks.update_status(
            task.id,
            final_status,
            summary=summary,
            completed=True,
        )
        self._audit.record(
            trace_id=task.trace_id,
            task_id=task.id,
            actor_id="orchestrator",
            event_type="TASK_FINISHED",
            decision=final_status.value.upper(),
            details={"summary": summary},
        )
        return state

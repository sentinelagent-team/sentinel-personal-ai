"""Permission Manager enforcing local policies and SentinelAgent security boundaries."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from personal_ai.core.agent_registry.registry import AgentRegistry
from personal_ai.core.approvals.manager import ApprovalManager
from personal_ai.core.audit.manager import AuditManager
from personal_ai.core.tool_registry.registry import ToolRegistry
from personal_ai.integrations.computer.executor import (
    WorkspaceBoundaryError,
    resolve_step_paths_and_digest,
)
from personal_ai.integrations.sentinelagent.client import (
    SecurityClient,
    SecurityClientError,
    SecurityServiceUnavailableError,
)
from personal_ai.schemas.security import (
    ActionDecision,
    ActionDecisionResponse,
    ActionOutcomeRecord,
    AuthorizeActionIntent,
    DeliverMessageRequest,
    EdgeDecision,
    ExecutionGrant,
    GrantRedeemRequest,
    GrantRedeemResult,
    OperatorApprovalProof,
    OutcomeStatus,
    SentinelEdgeRequest,
    compute_canonical_digest,
)
from personal_ai.schemas.tasks import PlannedStep


@dataclass(frozen=True)
class PermissionCheckResult:
    allowed: bool
    requires_approval: bool
    reason: str
    grant: ExecutionGrant | None = None
    audit_event_id: str | None = None


class PermissionManager:
    """Validates local tool permissions and mediates authorization through SentinelAgent."""

    def __init__(
        self,
        *,
        agent_registry: AgentRegistry,
        tool_registry: ToolRegistry,
        security_client: SecurityClient,
        approval_manager: ApprovalManager,
        audit_manager: AuditManager,
        fail_closed: bool = True,
        command_centre_runtime_id: str = "runtime-command-centre",
        executor_runtime_id: str = "runtime-executor",
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self._agents = agent_registry
        self._tools = tool_registry
        self._security = security_client
        self._approvals = approval_manager
        self._audit = audit_manager
        self._fail_closed = fail_closed
        self._command_centre_runtime_id = command_centre_runtime_id
        self._executor_runtime_id = executor_runtime_id
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)

    def mediate_delegation(
        self,
        *,
        target_agent_id: str,
        task_id: str,
        trace_id: str,
        command_summary: str,
    ) -> tuple[bool, str]:
        """Route command-centre -> agent delegation through SentinelAgent DeliverMessage/Edge."""
        manifest = self._agents.get(target_agent_id)
        if manifest is None:
            return False, f"Unknown agent '{target_agent_id}'"
        if not self._agents.is_executable(target_agent_id):
            return False, f"Agent '{target_agent_id}' is not implemented or not active ({manifest.status.value})"

        payload_digest = compute_canonical_digest(
            {"task_id": task_id, "agent": target_agent_id, "summary": command_summary}
        )
        msg_req = DeliverMessageRequest(
            message_id=f"msg-{uuid4().hex[:14]}",
            task_id=task_id,
            trace_id=trace_id,
            source_runtime_id=self._command_centre_runtime_id,
            target_runtime_id=manifest.runtime_id,
            message_type="task_delegation",
            payload_digest=payload_digest,
            requested_permission="delegate",
        )
        try:
            caps = self._security.capabilities()
            if caps.supports_v1_actions and "deliver_message" in caps.enabled_operations:
                res = self._security.deliver_message(msg_req)
                ok = res.delivered and res.decision == EdgeDecision.ALLOW
                reason = res.reason
            else:
                # Edge-only SentinelAgent compatibility path
                edge_res = self._security.check_edge(
                    SentinelEdgeRequest(
                        request_id=f"edge-{uuid4().hex[:14]}",
                        trace_id=trace_id,
                        edge_id=f"command-centre->{target_agent_id}",
                        source_runtime_id=self._command_centre_runtime_id,
                        target_runtime_id=manifest.runtime_id,
                        action="task_delegation",
                        requested_permission="delegate",
                        payload_hash=payload_digest,
                        source_logical_id="command-centre",
                        target_logical_id=manifest.logical_id,
                    )
                )
                ok = edge_res.accepted and edge_res.decision == EdgeDecision.ALLOW
                reason = edge_res.reason
        except SecurityClientError as exc:
            self._audit.record(
                trace_id=trace_id,
                task_id=task_id,
                actor_id="permission-manager",
                event_type="DELEGATION_SECURITY_ERROR",
                decision="DENY",
                details={"error": type(exc).__name__, "detail": str(exc)},
            )
            return False, f"Security check failed (fail-closed): {exc}"

        self._audit.record(
            trace_id=trace_id,
            task_id=task_id,
            actor_id="permission-manager",
            event_type="DELEGATION_CHECK",
            decision="ALLOW" if ok else "DENY",
            details={"target_agent": target_agent_id, "reason": reason},
        )
        return ok, reason

    def authorize_step(
        self,
        *,
        task_id: str,
        trace_id: str,
        step: PlannedStep,
        workspace: str | None = None,
        destination: str | None = None,
    ) -> PermissionCheckResult:
        """Check local manifest, tool policy, approval binding, and SentinelAgent grant."""
        manifest = self._agents.get(step.agent_id)
        if manifest is None or not self._agents.is_executable(step.agent_id):
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Agent '{step.agent_id}' is not active/executable",
            )

        tool_def = self._tools.get(step.tool_name)
        if tool_def is None:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Unknown or unregistered tool '{step.tool_name}'",
            )
        if manifest.role not in tool_def.allowed_agent_roles:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Role '{manifest.role}' is not permitted to use tool '{step.tool_name}'",
            )
        if step.tool_name not in manifest.permitted_tools:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Tool '{step.tool_name}' not in manifest permitted_tools",
            )

        try:
            ws_tuple = self._allowed_workspaces or ((Path(workspace),) if workspace else ())
            _, arg_digest, resolved_ws, resolved_dst = resolve_step_paths_and_digest(
                tool_name=step.tool_name,
                operation=step.operation,
                target_resource=step.target_resource,
                arguments=step.arguments,
                allowed_workspaces=ws_tuple,
            )
            if resolved_ws is not None:
                workspace = resolved_ws
            if resolved_dst is not None:
                destination = resolved_dst
        except WorkspaceBoundaryError:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason="Workspace boundary check failed during authorization",
            )

        # Verify operator approval if required locally or by step flag
        needs_local_approval = bool(step.requires_approval or tool_def.requires_approval_by_default)
        approved_record = self._approvals.verify_valid_approval(
            task_id=task_id, step_id=step.step_id, expected_digest=arg_digest,
        )
        if needs_local_approval and approved_record is None:
            return PermissionCheckResult(
                allowed=False, requires_approval=True,
                reason="Operator approval required or invalidated due to payload change",
            )

        approval_proof_obj: OperatorApprovalProof | None = None
        if approved_record is not None:
            if approved_record.approval_proof is None:
                return PermissionCheckResult(
                    allowed=False,
                    requires_approval=True,
                    reason="Missing cryptographic operator approval signature",
                )
            approval_proof_obj = OperatorApprovalProof.model_validate(approved_record.approval_proof)

        intent = AuthorizeActionIntent(
            intent_id=f"intent-{uuid4().hex[:14]}",
            task_id=task_id,
            trace_id=trace_id,
            runtime_id=manifest.runtime_id,
            executor_id=self._executor_runtime_id,
            tool_id=tool_def.tool_id,
            tool_version=tool_def.version,
            operation=step.operation,
            workspace=workspace,
            resource=destination or step.target_resource,
            destination=destination or step.target_resource,
            argument_digest=arg_digest,
            nonce=uuid4().hex,
            approval_reference=approved_record.id if approved_record else None,
            approval_digest=approved_record.canonical_digest if approved_record else None,
            approval_proof=approval_proof_obj,
        )

        try:
            caps = self._security.capabilities()
            if not caps.supports_v1_actions:
                # Fail closed for side-effecting steps if connected SentinelAgent does not expose v1 action grants
                if tool_def.side_effecting and self._fail_closed:
                    return PermissionCheckResult(
                        allowed=False,
                        requires_approval=False,
                        reason=(
                            "SentinelAgent endpoint does not support v1 AuthorizeAction/RedeemGrant "
                            "(fail-closed for side-effecting operations)"
                        ),
                    )
                edge = self._security.check_edge(
                    SentinelEdgeRequest(
                        request_id=f"edge-{uuid4().hex[:14]}",
                        trace_id=trace_id,
                        edge_id=f"{manifest.logical_id}->executor",
                        source_runtime_id=manifest.runtime_id,
                        target_runtime_id=self._executor_runtime_id,
                        action=step.operation,
                        requested_permission=tool_def.required_permission,
                        resource_id=step.target_resource,
                        payload_hash=arg_digest,
                    )
                )
                return PermissionCheckResult(
                    allowed=edge.accepted and edge.decision == EdgeDecision.ALLOW,
                    requires_approval=False,
                    reason=edge.reason,
                )

            decision_resp: ActionDecisionResponse = self._security.authorize_action(intent)
        except SecurityServiceUnavailableError as exc:
            self._audit.record(
                trace_id=trace_id,
                task_id=task_id,
                actor_id="permission-manager",
                event_type="ACTION_AUTH_UNAVAILABLE",
                decision="DENY",
                details={"step_id": step.step_id, "error": str(exc)},
            )
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Security service unavailable (fail-closed): {exc}",
            )
        except SecurityClientError as exc:
            self._audit.record(
                trace_id=trace_id,
                task_id=task_id,
                actor_id="permission-manager",
                event_type="ACTION_AUTH_ERROR",
                decision="DENY",
                details={"step_id": step.step_id, "error": str(exc)},
            )
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Security authorization rejected: {exc}",
            )

        if decision_resp.decision == ActionDecision.APPROVAL_REQUIRED:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=True,
                reason=decision_resp.reason,
                audit_event_id=decision_resp.audit_event_id,
            )

        if decision_resp.decision != ActionDecision.ALLOW or decision_resp.grant is None:
            self._audit.record(
                trace_id=trace_id,
                task_id=task_id,
                actor_id="permission-manager",
                event_type="ACTION_AUTH_DENIED",
                decision="DENY",
                details={"step_id": step.step_id, "reason": decision_resp.reason},
            )
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=decision_resp.reason,
                audit_event_id=decision_resp.audit_event_id,
            )

        self._audit.record(
            trace_id=trace_id,
            task_id=task_id,
            actor_id="permission-manager",
            event_type="ACTION_AUTHORIZED",
            decision="ALLOW",
            details={
                "step_id": step.step_id,
                "tool": step.tool_name,
                "grant_id": decision_resp.grant.grant_id,
            },
        )
        return PermissionCheckResult(
            allowed=True,
            requires_approval=False,
            reason=decision_resp.reason,
            grant=decision_resp.grant,
            audit_event_id=decision_resp.audit_event_id,
        )

    def redeem_grant(
        self,
        *,
        grant: ExecutionGrant,
        actual_argument_digest: str,
        workspace: str | None = None,
        destination: str | None = None,
    ) -> GrantRedeemResult:
        """Atomically verify and redeem a one-time ExecutionGrant right before execution."""
        try:
            return self._security.redeem_grant(
                GrantRedeemRequest(
                    grant_id=grant.grant_id,
                    executor_id=self._executor_runtime_id,
                    runtime_id=grant.runtime_id,
                    tool_id=grant.tool_id,
                    operation=grant.operation,
                    workspace=workspace if workspace is not None else grant.workspace,
                    destination=destination if destination is not None else grant.destination,
                    trace_id=grant.trace_id,
                    actual_argument_digest=actual_argument_digest,
                )
            )
        except SecurityClientError as exc:
            return GrantRedeemResult(
                redeemed=False,
                reason=f"Grant redemption failed (fail-closed): {exc}",
                grant_id=grant.grant_id,
            )

    def build_outcome_record(
        self,
        *,
        task_id: str,
        trace_id: str,
        runtime_id: str,
        tool_id: str,
        decision_or_grant_id: str | None,
        outcome: OutcomeStatus,
        duration_ms: int,
        error_class: str | None = None,
        provider_receipt_digest: str | None = None,
    ) -> ActionOutcomeRecord:
        return ActionOutcomeRecord(
            event_id=f"out-{uuid4().hex[:14]}",
            task_id=task_id,
            trace_id=trace_id,
            runtime_id=runtime_id,
            tool_id=tool_id,
            decision_or_grant_id=decision_or_grant_id,
            outcome=outcome,
            duration_ms=duration_ms,
            error_class=error_class,
            provider_receipt_digest=provider_receipt_digest,
        )

    def send_outcome_record(self, record: ActionOutcomeRecord) -> tuple[bool, str | None]:
        """Transmit an outcome record to SentinelAgent without inventing success on outage."""
        try:
            ok = self._security.record_outcome(record)
            return ok, None if ok else "record_outcome returned False"
        except SecurityClientError as exc:
            self._audit.record(
                trace_id=record.trace_id,
                task_id=record.task_id,
                actor_id="permission-manager",
                event_type="OUTCOME_RECORD_FAILED",
                decision="WARN",
                details={"error": str(exc), "outcome": record.outcome.value},
            )
            return False, str(exc)

    def record_outcome(
        self,
        *,
        task_id: str,
        trace_id: str,
        runtime_id: str,
        tool_id: str,
        decision_or_grant_id: str | None,
        outcome: OutcomeStatus,
        duration_ms: int,
        error_class: str | None = None,
        provider_receipt_digest: str | None = None,
    ) -> tuple[bool, ActionOutcomeRecord, str | None]:
        record = self.build_outcome_record(
            task_id=task_id,
            trace_id=trace_id,
            runtime_id=runtime_id,
            tool_id=tool_id,
            decision_or_grant_id=decision_or_grant_id,
            outcome=outcome,
            duration_ms=duration_ms,
            error_class=error_class,
            provider_receipt_digest=provider_receipt_digest,
        )
        ok, err = self.send_outcome_record(record)
        return ok, record, err

    def authorize_retry_delivery(
        self,
        *,
        task_id: str,
        trace_id: str,
        step: PlannedStep,
        authorized_grant_id: str,
    ) -> PermissionCheckResult:
        """Re-verify approval validity + live SentinelAgent edge/health for a transient retry."""
        manifest = self._agents.get(step.agent_id)
        if manifest is None or not self._agents.is_executable(step.agent_id):
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Agent '{step.agent_id}' is not active/executable",
            )
        tool_def = self._tools.get(step.tool_name)
        if tool_def is None or step.tool_name not in manifest.permitted_tools:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Tool '{step.tool_name}' is not permitted",
            )
        if not authorized_grant_id:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=True,
                reason="Missing prior ExecutionGrant binding for retry",
            )

        _, arg_digest, _, _ = resolve_step_paths_and_digest(
            tool_name=step.tool_name,
            operation=step.operation,
            target_resource=step.target_resource,
            arguments=step.arguments,
            allowed_workspaces=self._allowed_workspaces,
        )
        approved_record = self._approvals.verify_valid_approval(
            task_id=task_id, step_id=step.step_id, expected_digest=arg_digest
        )
        if approved_record is None or approved_record.approval_proof is None:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=True,
                reason="Operator approval expired or invalidated prior to retry",
            )

        try:
            caps = self._security.capabilities()
            if not caps.enforcement_ready:
                return PermissionCheckResult(
                    allowed=False,
                    requires_approval=False,
                    reason="SentinelAgent enforcement not ready (fail-closed)",
                )
            edge = self._security.check_edge(
                SentinelEdgeRequest(
                    request_id=f"retry-edge-{uuid4().hex[:14]}",
                    trace_id=trace_id,
                    edge_id=f"{manifest.logical_id}->executor",
                    source_runtime_id=manifest.runtime_id,
                    target_runtime_id=self._executor_runtime_id,
                    action=step.operation,
                    requested_permission=tool_def.required_permission,
                    resource_id=step.target_resource,
                    payload_hash=arg_digest,
                )
            )
        except SecurityServiceUnavailableError as exc:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Security service unavailable (fail-closed): {exc}",
            )
        except SecurityClientError as exc:
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=f"Security check rejected: {exc}",
            )

        if not (edge.accepted and edge.decision == EdgeDecision.ALLOW):
            return PermissionCheckResult(
                allowed=False,
                requires_approval=False,
                reason=edge.reason,
            )

        return PermissionCheckResult(
            allowed=True,
            requires_approval=False,
            reason=f"retry_edge_allowed:{authorized_grant_id}",
            audit_event_id=None,
        )

"""Approval Manager binding operator approvals to canonical payload digests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import uuid4

from personal_ai.core.agent_registry.registry import AgentRegistry
from personal_ai.core.audit.manager import AuditManager
from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.schemas.security import compute_canonical_digest, utc_now_iso
from personal_ai.schemas.tasks import ApprovalRequest, ApprovalStatus
from personal_ai.security.operator_signing import OperatorApprovalSigner


class SelfApprovalRejectedError(PermissionError):
    """Raised when an agent or non-operator attempts to approve an action."""


class ApprovalDigestMismatchError(ValueError):
    """Raised when approved content changed prior to execution."""


class ApprovalManager:
    """Manages operator approval lifecycle, deduplication, and anti-self-approval invariants."""

    def __init__(
        self,
        store: SQLiteStore,
        agent_registry: AgentRegistry,
        audit: AuditManager,
        *,
        approval_ttl_seconds: float = 1800.0,
        operator_signer: OperatorApprovalSigner | None = None,
    ) -> None:
        self._store = store
        self._agent_registry = agent_registry
        self._audit = audit
        self._approval_ttl_seconds = approval_ttl_seconds
        self._operator_signer = operator_signer
        self._lock = RLock()

    def create_request(
        self,
        *,
        task_id: str,
        step_id: str | None,
        action_type: str,
        summary: str,
        preview_text: str,
        payload: dict,
        requested_by_agent: str,
        trace_id: str,
        tool_name: str | None = None,
        workspace: str | None = None,
        destination: str | None = None,
        runtime_id: str | None = None,
        executor_id: str = "runtime-executor",
        expires_in_seconds: float | None = None,
    ) -> ApprovalRequest:
        digest = compute_canonical_digest(payload)
        now = datetime.now(timezone.utc)
        with self._lock:
            task = self._store.get_task(task_id)
            if task is not None:
                for existing in task.approvals:
                    if (
                        existing.step_id == step_id
                        and existing.status == ApprovalStatus.PENDING
                        and existing.canonical_digest == digest
                    ):
                        not_expired = (
                            not existing.expires_at
                            or now <= datetime.fromisoformat(existing.expires_at)
                        )
                        if not_expired:
                            return existing

            manifest = self._agent_registry.get(requested_by_agent)
            resolved_runtime_id = runtime_id or (
                manifest.runtime_id if manifest is not None else requested_by_agent
            )
            ttl_sec = (
                float(expires_in_seconds)
                if expires_in_seconds is not None
                else self._approval_ttl_seconds
            )
            expires = (now + timedelta(seconds=ttl_sec)).isoformat()
            req = ApprovalRequest(
                id=f"apr-{uuid4().hex[:14]}",
                task_id=task_id,
                step_id=step_id,
                action_type=action_type,
                summary=summary,
                preview_text=preview_text,
                canonical_digest=digest,
                requested_by_agent=requested_by_agent,
                tool_name=tool_name or (str(payload.get("tool")) if isinstance(payload, dict) and payload.get("tool") else None),
                workspace=workspace if workspace is not None else (str(payload.get("workspace")) if isinstance(payload, dict) and payload.get("workspace") is not None else None),
                destination=destination if destination is not None else (str(payload.get("destination")) if isinstance(payload, dict) and payload.get("destination") is not None else None),
                runtime_id=resolved_runtime_id,
                executor_id=executor_id,
                status=ApprovalStatus.PENDING,
                expires_at=expires,
            )
            self._store.save_approval(req)
            self._audit.record(
                trace_id=trace_id,
                task_id=task_id,
                actor_id=requested_by_agent,
                event_type="APPROVAL_REQUESTED",
                decision="PENDING",
                details={
                    "approval_id": req.id,
                    "step_id": step_id,
                    "action_type": action_type,
                    "canonical_digest": digest,
                },
            )
            return req

    def decide(
        self,
        approval_id: str,
        *,
        approve: bool,
        actor_id: str,
        actor_is_operator: bool,
        reason: str | None = None,
        trace_id: str | None = None,
    ) -> ApprovalRequest:
        with self._lock:
            req = self._store.get_approval(approval_id)
            if req is None:
                raise KeyError(f"Unknown approval request '{approval_id}'")

            task = self._store.get_task(req.task_id)
            effective_trace = (
                trace_id
                if trace_id and trace_id != "operator-ui"
                else (task.trace_id if task is not None else "operator-ui")
            )

            # Enforce mandatory rule: an agent MUST NOT approve its own or any high-risk action.
            known_agent_ids = {m.logical_id for m in self._agent_registry.list_all()} | {
                m.runtime_id for m in self._agent_registry.list_all()
            }
            if (
                not actor_is_operator
                or actor_id == req.requested_by_agent
                or actor_id in known_agent_ids
                or actor_id.startswith("runtime-")
                or actor_id.endswith("-agent")
            ):
                self._audit.record(
                    trace_id=effective_trace,
                    task_id=req.task_id,
                    actor_id=actor_id,
                    event_type="APPROVAL_SELF_APPROVAL_BLOCKED",
                    decision="DENY",
                    details={"approval_id": approval_id, "source": "operator-ui"},
                )
                raise SelfApprovalRejectedError(
                    "Agents and non-operator callers cannot approve protected actions"
                )

            if req.status != ApprovalStatus.PENDING:
                return req

            if req.expires_at and datetime.now(timezone.utc) > datetime.fromisoformat(req.expires_at):
                expired = req.model_copy(
                    update={
                        "status": ApprovalStatus.EXPIRED,
                        "decided_at": utc_now_iso(),
                        "decision_by": actor_id,
                        "decision_reason": "approval_expired",
                    }
                )
                self._store.save_approval(expired)
                return expired

            new_status = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
            decided_at_iso = utc_now_iso()
            proof: dict | None = None
            if approve and self._operator_signer is not None:
                step_tool = req.tool_name
                if not step_tool and task is not None:
                    for st in task.steps:
                        if st.id == req.step_id:
                            step_tool = st.tool_name
                            break
                manifest = self._agent_registry.get(req.requested_by_agent)
                runtime_id = req.runtime_id or (
                    manifest.runtime_id if manifest is not None else req.requested_by_agent
                )
                expires_iso = req.expires_at or (
                    datetime.now(timezone.utc) + timedelta(seconds=self._approval_ttl_seconds)
                ).isoformat()
                proof = self._operator_signer.sign_approval(
                    approval_id=req.id,
                    task_id=req.task_id,
                    step_id=req.step_id or "-",
                    trace_id=effective_trace,
                    runtime_id=runtime_id,
                    executor_id=req.executor_id or "runtime-executor",
                    tool_id=step_tool or req.action_type,
                    operation=req.action_type,
                    argument_digest=req.canonical_digest,
                    workspace=req.workspace,
                    destination=req.destination,
                    approved_by=actor_id,
                    issued_at=decided_at_iso,
                    expires_at=expires_iso,
                )
            decided = req.model_copy(
                update={
                    "status": new_status,
                    "decision_by": actor_id,
                    "decision_reason": reason
                    or ("approved_by_operator" if approve else "rejected_by_operator"),
                    "decided_at": decided_at_iso,
                    "approval_proof": proof,
                }
            )
            self._store.save_approval(decided)
            self._audit.record(
                trace_id=effective_trace,
                task_id=req.task_id,
                actor_id=actor_id,
                event_type="APPROVAL_DECIDED",
                decision=new_status.value.upper(),
                details={
                    "source": "operator-ui",
                    "approval_id": decided.id,
                    "step_id": decided.step_id,
                    "canonical_digest": decided.canonical_digest,
                },
            )
            return decided

    def invalidate_for_task_edit(
        self, *, task_id: str, reason: str, actor_id: str, trace_id: str
    ) -> list[ApprovalRequest]:
        """Invalidate pending or approved approvals when task arguments or plan are edited."""
        with self._lock:
            task = self._store.get_task(task_id)
            if task is None:
                return []
            invalidated: list[ApprovalRequest] = []
            for apr in task.approvals:
                if apr.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
                    upd = apr.model_copy(
                        update={
                            "status": ApprovalStatus.INVALIDATED,
                            "invalidated_reason": reason,
                            "decided_at": utc_now_iso(),
                        }
                    )
                    self._store.save_approval(upd)
                    invalidated.append(upd)
            if invalidated:
                self._audit.record(
                    trace_id=trace_id,
                    task_id=task_id,
                    actor_id=actor_id,
                    event_type="APPROVAL_INVALIDATED",
                    decision="INVALIDATED",
                    details={"reason": reason, "count": len(invalidated)},
                )
            return invalidated

    def verify_valid_approval(
        self,
        *,
        task_id: str,
        step_id: str,
        expected_digest: str,
    ) -> ApprovalRequest | None:
        """Return matching APPROVED request iff digest matches and not expired/invalidated."""
        with self._lock:
            task = self._store.get_task(task_id)
            if task is None:
                return None
            for apr in reversed(task.approvals):
                if apr.step_id == step_id and apr.status == ApprovalStatus.APPROVED:
                    if (
                        apr.expires_at
                        and datetime.now(timezone.utc) > datetime.fromisoformat(apr.expires_at)
                    ):
                        return None
                    if apr.canonical_digest != expected_digest:
                        return None
                    return apr
            return None

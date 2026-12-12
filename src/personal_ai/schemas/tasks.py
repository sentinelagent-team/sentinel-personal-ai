"""Task, step, approval, and audit schemas for Personal AI."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

from personal_ai.schemas.security import utc_now_iso


class TaskStatus(str, Enum):
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"
    OUTCOME_UNKNOWN = "outcome_unknown"


class StepStatus(str, Enum):
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    INVALIDATED = "invalidated"
    EXPIRED = "expired"


class PlannedStep(BaseModel):
    step_id: str
    step_index: int
    title: str
    agent_id: str
    tool_name: str
    operation: str
    target_resource: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False
    approval_reason: str | None = None
    depends_on: list[str] = Field(default_factory=list)


class ExecutionPlan(BaseModel):
    plan_id: str
    command_text: str
    intent_summary: str
    selected_agent_id: str
    steps: list[PlannedStep] = Field(default_factory=list)
    matched_intent: bool = True
    routing_mode: Literal["matched", "unmatched", "greeting"] = "matched"
    unmatched_reason: str | None = None
    untrusted_inputs_present: bool = False
    created_at: str = Field(default_factory=utc_now_iso)


class TaskStepRecord(BaseModel):
    id: str
    task_id: str
    step_index: int
    title: str
    agent_id: str = "computer-agent"
    tool_name: str
    operation: str = "execute"
    target_resource: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False
    depends_on: list[str] = Field(default_factory=list)
    status: StepStatus = StepStatus.PLANNED
    output: dict[str, Any] | None = None
    verification: dict[str, Any] | None = None
    error_message: str | None = None
    updated_at: str = Field(default_factory=utc_now_iso)


class ApprovalRequest(BaseModel):
    id: str
    task_id: str
    step_id: str | None = None
    action_type: str
    summary: str
    preview_text: str
    canonical_digest: str
    requested_by_agent: str
    tool_name: str | None = None
    workspace: str | None = None
    destination: str | None = None
    runtime_id: str | None = None
    executor_id: str = "runtime-executor"
    approval_proof: dict[str, Any] | None = None
    status: ApprovalStatus = ApprovalStatus.PENDING
    decision_by: str | None = None
    decision_reason: str | None = None
    invalidated_reason: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    decided_at: str | None = None
    expires_at: str | None = None


class TaskRecord(BaseModel):
    id: str
    command_text: str
    status: TaskStatus = TaskStatus.PLANNED
    selected_agent_id: str
    plan: ExecutionPlan | None = None
    summary: str | None = None
    error_message: str | None = None
    trace_id: str
    cancel_requested: bool = False
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    started_at: str | None = None
    completed_at: str | None = None
    steps: list[TaskStepRecord] = Field(default_factory=list)
    approvals: list[ApprovalRequest] = Field(default_factory=list)


class AuditEventRecord(BaseModel):
    id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    trace_id: str
    task_id: str | None = None
    actor_id: str
    event_type: str
    decision: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)

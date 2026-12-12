"""Typed schemas for SentinelAgent edge wire format and Proposed Service Contract v1."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def normalize_canonical_value(value: Any) -> Any:
    """Deterministically normalize nested mappings/lists/paths/enums for canonical JSON hashing."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values cannot be canonically hashed")
        return value
    if isinstance(value, Enum):
        return normalize_canonical_value(value.value)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        return {
            str(k): normalize_canonical_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [normalize_canonical_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(normalize_canonical_value(item) for item in value)
    return str(value)


def canonical_json_bytes(payload: Any) -> bytes:
    """Encode payload into deterministic compact UTF-8 canonical JSON bytes."""
    normalized = normalize_canonical_value(payload)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_canonical_digest(payload: Any) -> str:
    """Compute SHA-256 hex digest over canonical JSON representation."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def build_step_digest_payload(
    *,
    tool_name: str,
    operation: str,
    target_resource: str | None,
    arguments: Mapping[str, Any],
    workspace: str | None = None,
    destination: str | None = None,
    source_workspace: str | None = None,
    source_resolved: str | None = None,
    runtime_id: str | None = None,
    executor_id: str | None = None,
) -> dict[str, Any]:
    """Build the single shared canonical payload hashed for authorization and redemption."""
    payload: dict[str, Any] = {
        "tool": tool_name,
        "operation": operation,
        "target": target_resource,
        "arguments": normalize_canonical_value(dict(arguments)),
    }
    if workspace is not None:
        payload["workspace"] = workspace
    if destination is not None:
        payload["destination"] = destination
    if source_workspace is not None:
        payload["source_workspace"] = source_workspace
    if source_resolved is not None:
        payload["source_resolved"] = source_resolved
    if runtime_id is not None:
        payload["runtime_id"] = runtime_id
    if executor_id is not None:
        payload["executor_id"] = executor_id
    return payload


class EdgeDecision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    RESTRICT = "RESTRICT"
    THROTTLE = "THROTTLE"


class SentinelEdgeRequest(BaseModel):
    """Exact allowlisted payload accepted by SentinelAgent POST /api/edge-requests."""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    trace_id: str
    edge_id: str
    source_runtime_id: str
    target_runtime_id: str
    action: str
    requested_permission: str
    resource_id: str | None = None
    payload_hash: str | None = None
    timestamp: str = Field(default_factory=utc_now_iso)
    protocol_version: str = "1.0"
    source_logical_id: str | None = None
    target_logical_id: str | None = None
    parent_event_id: str | None = None
    root_event_id: str | None = None
    attempt: int = 1
    sender_token: str | None = None


def compute_sentinel_sender_token(request: SentinelEdgeRequest, secret: bytes) -> str:
    """Match SentinelAgent's canonical HMAC-SHA256 sender_token calculation."""
    if len(secret) < 16:
        raise ValueError("sender_auth_secret must be at least 16 bytes")
    canonical = json.dumps(
        {
            "request_id": request.request_id,
            "trace_id": request.trace_id,
            "edge_id": request.edge_id,
            "source_runtime_id": request.source_runtime_id,
            "target_runtime_id": request.target_runtime_id,
            "action": request.action,
            "requested_permission": request.requested_permission,
            "payload_hash": request.payload_hash,
            "timestamp": request.timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


class SentinelEdgeResponse(BaseModel):
    """Exact response returned by SentinelAgent POST /api/edge-requests."""

    accepted: bool
    request_id: str
    edge_id: str
    decision: EdgeDecision
    reason: str
    event_queued: bool


class ServiceHealth(BaseModel):
    healthy: bool
    service: str
    status_code: int | None = None
    detail: str | None = None


class ServiceCapabilities(BaseModel):
    """Service Contract v1 discovery document."""

    service_id: str
    contract_version: str = "1.0"
    supported_contract_versions: list[str] = Field(default_factory=lambda: ["1.0"])
    enabled_operations: list[str] = Field(
        default_factory=lambda: [
            "check_edge",
            "deliver_message",
            "authorize_action",
            "redeem_grant",
            "record_outcome",
        ]
    )
    enforcement_ready: bool = True
    policy_revision: str = "unknown"
    supports_v1_actions: bool = False
    supports_signed_operator_approvals: bool = False


class ActionDecision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"


class DeliverMessageRequest(BaseModel):
    """Proposed Service Contract v1: DeliverMessage."""

    contract_version: str = "1.0"
    message_id: str
    task_id: str
    trace_id: str
    parent_event_id: str | None = None
    source_runtime_id: str
    target_runtime_id: str
    message_type: str
    timestamp: str = Field(default_factory=utc_now_iso)
    payload_digest: str
    requested_permission: str


class DeliverMessageResult(BaseModel):
    delivered: bool
    decision: EdgeDecision
    reason: str
    message_id: str
    audit_event_id: str | None = None


def compute_caller_signature(
    *,
    method: str,
    path: str,
    caller_id: str,
    timestamp: str,
    nonce: str,
    body_bytes: bytes,
    secret: bytes,
) -> str:
    """Compute canonical HMAC-SHA256 caller authentication signature for SentinelAgent v1."""
    if len(secret) < 16:
        raise ValueError("Runtime caller secret must be at least 16 bytes")
    payload_sha256 = hashlib.sha256(body_bytes).hexdigest()
    canonical = (
        f"{method.upper()}\n{path}\n{caller_id}\n{timestamp}\n{nonce}\n{payload_sha256}"
    ).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


class OperatorApprovalProof(BaseModel):
    """Cryptographic Ed25519 operator approval bound to exact action and target identity."""

    schema_version: str = "1.0"
    key_id: str
    approval_id: str
    task_id: str
    step_id: str
    trace_id: str
    runtime_id: str
    executor_id: str
    tool_id: str
    operation: str
    argument_digest: str
    workspace: str = ""
    destination: str = ""
    approved_by: str
    issued_at: str
    expires_at: str
    signature: str


class AuthorizeActionIntent(BaseModel):
    """Proposed Service Contract v1: AuthorizeAction."""

    contract_version: str = "1.0"
    intent_id: str
    task_id: str
    trace_id: str
    parent_event_id: str | None = None
    runtime_id: str
    executor_id: str
    tool_id: str
    tool_version: str = "1.0"
    operation: str
    workspace: str | None = None
    resource: str | None = None
    argument_digest: str
    destination: str | None = None
    nonce: str
    approval_reference: str | None = None
    approval_digest: str | None = None
    approval_proof: OperatorApprovalProof | None = None


class ExecutionGrant(BaseModel):
    grant_id: str
    intent_id: str
    runtime_id: str
    executor_id: str
    tool_id: str
    operation: str
    workspace: str | None = None
    destination: str | None = None
    trace_id: str | None = None
    argument_digest: str
    issued_at: str
    expires_at: str
    one_time: bool = True
    approval_reference: str | None = None


class ActionDecisionResponse(BaseModel):
    decision: ActionDecision
    reason: str
    grant: ExecutionGrant | None = None
    audit_event_id: str | None = None


class GrantRedeemRequest(BaseModel):
    """Proposed Service Contract v1: RedeemGrant."""

    grant_id: str
    executor_id: str
    runtime_id: str
    tool_id: str
    operation: str
    workspace: str | None = None
    destination: str | None = None
    trace_id: str | None = None
    actual_argument_digest: str


class GrantRedeemResult(BaseModel):
    redeemed: bool
    reason: str
    grant_id: str


class OutcomeStatus(str, Enum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    OUTCOME_UNKNOWN = "outcome_unknown"


class ActionOutcomeRecord(BaseModel):
    """Proposed Service Contract v1: RecordOutcome."""

    event_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    task_id: str
    trace_id: str
    parent_event_id: str | None = None
    runtime_id: str
    tool_id: str
    decision_or_grant_id: str | None = None
    outcome: OutcomeStatus
    duration_ms: int = 0
    error_class: str | None = None
    provider_receipt_digest: str | None = None

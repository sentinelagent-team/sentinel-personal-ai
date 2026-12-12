"""SentinelAgent security adapter interface, HTTP client, and contract-compliant mock."""

from __future__ import annotations

import base64
import hmac
import json
import logging
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from personal_ai.schemas.security import (
    ActionDecision,
    ActionDecisionResponse,
    ActionOutcomeRecord,
    AuthorizeActionIntent,
    DeliverMessageRequest,
    DeliverMessageResult,
    EdgeDecision,
    ExecutionGrant,
    GrantRedeemRequest,
    GrantRedeemResult,
    SentinelEdgeRequest,
    SentinelEdgeResponse,
    ServiceCapabilities,
    ServiceHealth,
    canonical_json_bytes,
    compute_caller_signature,
    compute_sentinel_sender_token,
    utc_now_iso,
)

logger = logging.getLogger(__name__)


class SecurityClientError(RuntimeError):
    """Base error raised by the SentinelAgent client adapter."""


class SecurityServiceUnavailableError(SecurityClientError):
    """Raised when SentinelAgent is unreachable, times out, or returns an ambiguous response."""


class SecurityIdentityMismatchError(SecurityClientError):
    """Raised when SentinelAgent reports an unexpected service identity."""


class UnsupportedContractVersionError(SecurityClientError):
    """Raised when SentinelAgent lacks required contract version or v1 capabilities."""


class SecurityDeniedError(SecurityClientError):
    """Raised when SentinelAgent denies an operation or edge communication."""


class ApprovalRequiredError(SecurityClientError):
    """Raised when an operation requires operator approval prior to grant issuance."""


class SecurityClient(ABC):
    """Typed boundary through which Personal AI talks to SentinelAgent."""

    @abstractmethod
    def health(self) -> ServiceHealth:
        """Check liveness of SentinelAgent."""

    @abstractmethod
    def capabilities(self) -> ServiceCapabilities:
        """Discover supported contract versions, service identity, and readiness."""

    @abstractmethod
    def check_edge(self, request: SentinelEdgeRequest) -> SentinelEdgeResponse:
        """Submit an allowlisted EdgeRequest to POST /api/edge-requests."""

    @abstractmethod
    def deliver_message(self, request: DeliverMessageRequest) -> DeliverMessageResult:
        """Deliver an agent-to-agent message via Service Contract v1."""

    @abstractmethod
    def authorize_action(self, intent: AuthorizeActionIntent) -> ActionDecisionResponse:
        """Request authorization and an expiring execution grant for a typed tool intent."""

    @abstractmethod
    def redeem_grant(self, redeem: GrantRedeemRequest) -> GrantRedeemResult:
        """Atomically redeem a one-use execution grant right before effect execution."""

    @abstractmethod
    def record_outcome(self, outcome: ActionOutcomeRecord) -> bool:
        """Record sanitized execution outcome to SentinelAgent."""

    @abstractmethod
    def get_snapshot(self) -> dict[str, Any]:
        """Retrieve read-only operator telemetry from SentinelAgent."""

    @abstractmethod
    def close(self) -> None:
        """Release underlying client resources if any."""


@dataclass
class _MockGrantEntry:
    grant: ExecutionGrant
    revoked: bool = False
    redeemed: bool = False


@dataclass
class MockRuntimeRegistration:
    runtime_id: str
    logical_id: str
    status: str = "active"  # active | suspicious | quarantined | replaced
    permissions: set[str] = field(default_factory=set)
    allowed_targets: set[str] = field(default_factory=set)


class MockSentinelAgentClient(SecurityClient):
    """Deterministic in-memory adapter implementing Edge + Service Contract v1 semantics."""

    def __init__(
        self,
        *,
        service_id: str = "sentinelagent",
        contract_version: str = "1.0",
        grant_ttl_sec: float = 30.0,
        policy_revision: str = "mock-policy-v1",
        trusted_operator_keys: Mapping[str, Ed25519PublicKey | bytes | str] | None = None,
        require_signed_operator_approvals: bool = True,
    ) -> None:
        self._lock = RLock()
        self.service_id = service_id
        self.contract_version = contract_version
        self.grant_ttl_sec = grant_ttl_sec
        self.policy_revision = policy_revision
        self.require_signed_operator_approvals = require_signed_operator_approvals
        self._trusted_operator_keys: dict[str, Ed25519PublicKey] = {}
        self._consumed_operator_approvals: set[str] = set()
        self.runtimes: dict[str, MockRuntimeRegistration] = {
            "runtime-command-centre": MockRuntimeRegistration(
                runtime_id="runtime-command-centre",
                logical_id="command-centre",
                permissions={"delegate", "computer.plan", "email.plan", "messaging.plan", "daily.plan", "knowledge.plan", "voice.plan"},
                allowed_targets={
                    "runtime-computer-agent",
                    "runtime-email-agent",
                    "runtime-messaging-agent",
                    "runtime-daily-agent",
                    "runtime-knowledge-agent",
                    "runtime-voice-agent",
                    "runtime-executor",
                },
            ),
            "runtime-computer-agent": MockRuntimeRegistration(
                runtime_id="runtime-computer-agent",
                logical_id="computer-agent",
                permissions={
                    "computer.read",
                    "computer.write",
                    "computer.mkdir",
                    "computer.edit",
                    "computer.move",
                    "computer.copy",
                    "computer.delete_file",
                    "computer.test",
                    "computer.launch_app",
                    "computer.docs",
                    "computer.run_shell",
                },
                allowed_targets={"runtime-command-centre", "runtime-executor"},
            ),
            "runtime-email-agent": MockRuntimeRegistration(
                runtime_id="runtime-email-agent",
                logical_id="email-agent",
                permissions={
                    "email.read",
                    "email.search",
                    "email.summarize",
                    "email.draft",
                    "email.send",
                    "email.forward",
                    "email.label",
                    "email.attachment",
                },
                allowed_targets={"runtime-command-centre", "runtime-executor"},
            ),
            "runtime-messaging-agent": MockRuntimeRegistration(
                runtime_id="runtime-messaging-agent",
                logical_id="messaging-agent",
                permissions={
                    "messaging.read",
                    "messaging.search",
                    "messaging.summarize",
                    "messaging.draft",
                    "messaging.send",
                    "messaging.schedule",
                },
                allowed_targets={"runtime-command-centre", "runtime-executor"},
            ),
            "runtime-daily-agent": MockRuntimeRegistration(
                runtime_id="runtime-daily-agent",
                logical_id="daily-agent",
                permissions={
                    "daily.read",
                    "daily.write",
                    "daily.remind",
                    "daily.schedule",
                    "daily.delete",
                },
                allowed_targets={"runtime-command-centre", "runtime-executor"},
            ),
            "runtime-knowledge-agent": MockRuntimeRegistration(
                runtime_id="runtime-knowledge-agent",
                logical_id="knowledge-agent",
                permissions={
                    "knowledge.read",
                    "knowledge.import",
                    "knowledge.search",
                    "knowledge.answer",
                    "knowledge.delete",
                },
                allowed_targets={"runtime-command-centre", "runtime-executor"},
            ),
            "runtime-voice-agent": MockRuntimeRegistration(
                runtime_id="runtime-voice-agent",
                logical_id="voice-agent",
                permissions={
                    "voice.stt",
                    "voice.tts",
                    "voice.command",
                    "voice.call",
                },
                allowed_targets={"runtime-command-centre", "runtime-executor"},
            ),
            "runtime-executor": MockRuntimeRegistration(
                runtime_id="runtime-executor",
                logical_id="windows-executor",
                permissions={"executor.redeem"},
                allowed_targets={
                    "runtime-command-centre",
                    "runtime-computer-agent",
                    "runtime-email-agent",
                    "runtime-messaging-agent",
                    "runtime-daily-agent",
                    "runtime-knowledge-agent",
                    "runtime-voice-agent",
                },
            ),
        }

        self._seen_request_ids: set[str] = set()
        self._seen_nonces: set[str] = set()
        self._grants: dict[str, _MockGrantEntry] = {}
        self.outcomes: list[ActionOutcomeRecord] = []
        self.edge_history: list[dict[str, Any]] = []
        self.messages: list[DeliverMessageRequest] = []

        # Simulation controls for contract & failure testing
        self.simulate_outage: bool = False
        self.simulate_stale_risk: bool = False
        self.force_deny_reason: str | None = None
        self.force_accepted_with_deny: bool = False
        self.approval_required_operations: set[str] = {
            "delete_file",
            "move_path",
            "write_outside_workspace",
            "launch_app",
            "run_shell",
            "send",
            "send_email",
            "reply_email",
            "forward",
            "send_message",
            "schedule_message",
            "delete_task",
            "delete_document",
            "make_call",
            "email_send",
            "email_forward",
            "messaging_send",
            "daily_delete_task",
            "knowledge_delete_document",
            "voice_make_call",
        }
        self.sensitive_permissions_requiring_approval: set[str] = set()
        if trusted_operator_keys:
            self.register_trusted_operator_keys(trusted_operator_keys)

    def register_trusted_operator_keys(
        self, keys: Mapping[str, Ed25519PublicKey | bytes | str]
    ) -> None:
        with self._lock:
            for kid, raw in keys.items():
                if isinstance(raw, Ed25519PublicKey):
                    self._trusted_operator_keys[kid] = raw
                elif isinstance(raw, (bytes, bytearray)):
                    self._trusted_operator_keys[kid] = Ed25519PublicKey.from_public_bytes(bytes(raw))
                elif isinstance(raw, str):
                    txt = raw.strip()
                    if txt.startswith("-----BEGIN PUBLIC KEY-----"):
                        loaded = load_pem_public_key(txt.encode("utf-8"))
                        assert isinstance(loaded, Ed25519PublicKey)
                        self._trusted_operator_keys[kid] = loaded
                    elif len(txt) == 64:
                        try:
                            self._trusted_operator_keys[kid] = Ed25519PublicKey.from_public_bytes(
                                bytes.fromhex(txt)
                            )
                            continue
                        except ValueError:
                            pass
                    else:
                        self._trusted_operator_keys[kid] = Ed25519PublicKey.from_public_bytes(
                            base64.b64decode(txt, validate=True)
                        )

    def register_runtime(self, reg: MockRuntimeRegistration) -> None:
        with self._lock:
            self.runtimes[reg.runtime_id] = reg

    def revoke_grant(self, grant_id: str) -> None:
        with self._lock:
            entry = self._grants.get(grant_id)
            if entry is not None:
                entry.revoked = True

    def quarantine_runtime(self, runtime_id: str) -> None:
        with self._lock:
            if runtime_id in self.runtimes:
                self.runtimes[runtime_id].status = "quarantined"

    def _check_available(self) -> None:
        if self.simulate_outage:
            raise SecurityServiceUnavailableError("SentinelAgent service unavailable (simulated)")

    def health(self) -> ServiceHealth:
        self._check_available()
        return ServiceHealth(
            healthy=True,
            service=f"{self.service_id}-mock",
            status_code=200,
            detail="mock_ready",
        )

    def capabilities(self) -> ServiceCapabilities:
        self._check_available()
        major = self.contract_version.split(".", 1)[0]
        if major != "1":
            raise UnsupportedContractVersionError(
                f"Unsupported contract major version: {self.contract_version}"
            )
        return ServiceCapabilities(
            service_id=self.service_id,
            contract_version=self.contract_version,
            supported_contract_versions=[self.contract_version],
            enabled_operations=[
                "check_edge",
                "deliver_message",
                "authorize_action",
                "redeem_grant",
                "record_outcome",
            ],
            enforcement_ready=not self.simulate_stale_risk,
            policy_revision=self.policy_revision,
            supports_v1_actions=True,
            supports_signed_operator_approvals=bool(self._trusted_operator_keys),
        )

    def check_edge(self, request: SentinelEdgeRequest) -> SentinelEdgeResponse:
        self._check_available()
        with self._lock:
            if request.request_id in self._seen_request_ids:
                resp = SentinelEdgeResponse(
                    accepted=True,
                    request_id=request.request_id,
                    edge_id=request.edge_id,
                    decision=EdgeDecision.DENY,
                    reason="replay_detected",
                    event_queued=True,
                )
                self.edge_history.append(resp.model_dump())
                return resp

            self._seen_request_ids.add(request.request_id)

            if self.force_accepted_with_deny:
                resp = SentinelEdgeResponse(
                    accepted=True,
                    request_id=request.request_id,
                    edge_id=request.edge_id,
                    decision=EdgeDecision.DENY,
                    reason=self.force_deny_reason or "policy_denied_edge",
                    event_queued=True,
                )
                self.edge_history.append(resp.model_dump())
                return resp

            src = self.runtimes.get(request.source_runtime_id)
            dst = self.runtimes.get(request.target_runtime_id)
            if src is None or dst is None:
                decision, reason = EdgeDecision.DENY, "unknown_runtime_identity"
            elif src.status != "active" or dst.status != "active":
                decision, reason = EdgeDecision.DENY, "runtime_not_active"
            elif request.target_runtime_id not in src.allowed_targets:
                decision, reason = EdgeDecision.DENY, "target_not_allowed"
            elif request.requested_permission not in src.permissions and "*" not in src.permissions:
                decision, reason = EdgeDecision.DENY, "permission_denied"
            elif self.force_deny_reason:
                decision, reason = EdgeDecision.DENY, self.force_deny_reason
            else:
                decision, reason = EdgeDecision.ALLOW, "authorized"

            resp = SentinelEdgeResponse(
                accepted=True,
                request_id=request.request_id,
                edge_id=request.edge_id,
                decision=decision,
                reason=reason,
                event_queued=True,
            )
            self.edge_history.append(resp.model_dump())
            return resp

    def deliver_message(self, request: DeliverMessageRequest) -> DeliverMessageResult:
        self._check_available()
        if not request.contract_version.startswith("1."):
            raise UnsupportedContractVersionError(
                f"Unsupported DeliverMessage contract version: {request.contract_version}"
            )
        edge_resp = self.check_edge(
            SentinelEdgeRequest(
                request_id=f"msg-{request.message_id}",
                trace_id=request.trace_id,
                edge_id=f"{request.source_runtime_id}->{request.target_runtime_id}",
                source_runtime_id=request.source_runtime_id,
                target_runtime_id=request.target_runtime_id,
                action=request.message_type,
                requested_permission=request.requested_permission,
                payload_hash=request.payload_digest,
                parent_event_id=request.parent_event_id,
            )
        )
        delivered = edge_resp.decision == EdgeDecision.ALLOW
        if delivered:
            with self._lock:
                self.messages.append(request)
        return DeliverMessageResult(
            delivered=delivered,
            decision=edge_resp.decision,
            reason=edge_resp.reason,
            message_id=request.message_id,
            audit_event_id=f"evt-{uuid4().hex[:12]}",
        )

    def authorize_action(self, intent: AuthorizeActionIntent) -> ActionDecisionResponse:
        self._check_available()
        if not intent.contract_version.startswith("1."):
            raise UnsupportedContractVersionError(
                f"Unsupported AuthorizeAction contract version: {intent.contract_version}"
            )
        with self._lock:
            if self.simulate_stale_risk:
                return ActionDecisionResponse(
                    decision=ActionDecision.DENY,
                    reason="stale_risk_state",
                    audit_event_id=f"evt-{uuid4().hex[:12]}",
                )
            if self.force_deny_reason:
                return ActionDecisionResponse(
                    decision=ActionDecision.DENY,
                    reason=self.force_deny_reason,
                    audit_event_id=f"evt-{uuid4().hex[:12]}",
                )
            if intent.nonce in self._seen_nonces:
                return ActionDecisionResponse(
                    decision=ActionDecision.DENY,
                    reason="replay_nonce_detected",
                    audit_event_id=f"evt-{uuid4().hex[:12]}",
                )
            self._seen_nonces.add(intent.nonce)

            runtime = self.runtimes.get(intent.runtime_id)
            if runtime is None:
                return ActionDecisionResponse(
                    decision=ActionDecision.DENY,
                    reason="unknown_runtime_id",
                    audit_event_id=f"evt-{uuid4().hex[:12]}",
                )
            if runtime.status != "active":
                return ActionDecisionResponse(
                    decision=ActionDecision.DENY,
                    reason=f"runtime_{runtime.status}",
                    audit_event_id=f"evt-{uuid4().hex[:12]}",
                )

            role_prefix = runtime.logical_id.split("-", 1)[0]
            required_perm = f"{role_prefix}.{intent.operation}"
            compat_perm = f"computer.{intent.operation}"
            if (
                required_perm not in runtime.permissions
                and compat_perm not in runtime.permissions
                and intent.tool_id not in runtime.permissions
                and intent.operation not in runtime.permissions
                and "*" not in runtime.permissions
            ):
                return ActionDecisionResponse(
                    decision=ActionDecision.DENY,
                    reason=f"missing_permission:{required_perm}",
                    audit_event_id=f"evt-{uuid4().hex[:12]}",
                )

            needs_approval = (
                intent.operation in self.approval_required_operations
                or intent.tool_id in self.approval_required_operations
                or required_perm in self.sensitive_permissions_requiring_approval
            )
            if needs_approval or intent.approval_reference or intent.approval_proof is not None:
                if not intent.approval_reference and intent.approval_proof is None:
                    return ActionDecisionResponse(
                        decision=ActionDecision.APPROVAL_REQUIRED,
                        reason="operator_approval_required",
                        audit_event_id=f"evt-{uuid4().hex[:12]}",
                    )
                if not intent.approval_reference or not intent.approval_digest:
                    return ActionDecisionResponse(
                        decision=ActionDecision.DENY,
                        reason="operator_approval_reference_required",
                        audit_event_id=f"evt-{uuid4().hex[:12]}",
                    )
                if not hmac.compare_digest(intent.approval_digest, intent.argument_digest):
                    return ActionDecisionResponse(
                        decision=ActionDecision.DENY,
                        reason="approval_digest_mismatch",
                        audit_event_id=f"evt-{uuid4().hex[:12]}",
                    )
                if self.require_signed_operator_approvals:
                    proof = intent.approval_proof
                    if proof is None:
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_missing_signature",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    if not self._trusted_operator_keys:
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_keys_not_configured",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    pub = self._trusted_operator_keys.get(proof.key_id)
                    if pub is None:
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_untrusted_key",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    if (
                        proof.approval_id != intent.approval_reference
                        or proof.task_id != intent.task_id
                        or proof.trace_id != intent.trace_id
                        or proof.runtime_id != intent.runtime_id
                        or proof.executor_id != intent.executor_id
                        or proof.tool_id != intent.tool_id
                        or proof.operation != intent.operation
                        or not hmac.compare_digest(proof.argument_digest, intent.argument_digest)
                        or proof.workspace != (intent.workspace or "")
                        or proof.destination != (intent.destination or "")
                    ):
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_payload_mismatch",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    if (
                        proof.approved_by in self.runtimes
                        or proof.approved_by.startswith("runtime-")
                        or proof.approved_by.endswith("-agent")
                    ):
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_self_approval_not_allowed",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    try:
                        issued_dt = datetime.fromisoformat(proof.issued_at.replace("Z", "+00:00"))
                        expires_dt = datetime.fromisoformat(proof.expires_at.replace("Z", "+00:00"))
                    except ValueError:
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_invalid_timestamp",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    now_dt = datetime.now(timezone.utc)
                    if expires_dt <= issued_dt or expires_dt <= now_dt:
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_expired",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    msg = canonical_json_bytes(
                        {
                            "schema_version": proof.schema_version,
                            "key_id": proof.key_id,
                            "approval_id": proof.approval_id,
                            "task_id": proof.task_id,
                            "step_id": proof.step_id,
                            "trace_id": proof.trace_id,
                            "runtime_id": proof.runtime_id,
                            "executor_id": proof.executor_id,
                            "tool_id": proof.tool_id,
                            "operation": proof.operation,
                            "argument_digest": proof.argument_digest,
                            "workspace": proof.workspace,
                            "destination": proof.destination,
                            "approved_by": proof.approved_by,
                            "issued_at": proof.issued_at,
                            "expires_at": proof.expires_at,
                        }
                    )
                    try:
                        pub.verify(base64.b64decode(proof.signature, validate=True), msg)
                    except (ValueError, InvalidSignature):
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_invalid_signature",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    if proof.approval_id in self._consumed_operator_approvals:
                        return ActionDecisionResponse(
                            decision=ActionDecision.DENY,
                            reason="operator_approval_replayed",
                            audit_event_id=f"evt-{uuid4().hex[:12]}",
                        )
                    self._consumed_operator_approvals.add(proof.approval_id)

            now = datetime.now(timezone.utc)
            expires = now + timedelta(seconds=self.grant_ttl_sec)
            grant = ExecutionGrant(
                grant_id=f"grant-{uuid4().hex[:16]}",
                intent_id=intent.intent_id,
                runtime_id=intent.runtime_id,
                executor_id=intent.executor_id,
                tool_id=intent.tool_id,
                operation=intent.operation,
                workspace=intent.workspace,
                destination=intent.destination or intent.resource,
                trace_id=intent.trace_id,
                argument_digest=intent.argument_digest,
                issued_at=now.isoformat(),
                expires_at=expires.isoformat(),
                one_time=True,
                approval_reference=intent.approval_reference,
            )
            self._grants[grant.grant_id] = _MockGrantEntry(grant=grant)
            return ActionDecisionResponse(
                decision=ActionDecision.ALLOW,
                reason="authorized",
                grant=grant,
                audit_event_id=f"evt-{uuid4().hex[:12]}",
            )

    def redeem_grant(self, redeem: GrantRedeemRequest) -> GrantRedeemResult:
        self._check_available()
        with self._lock:
            entry = self._grants.get(redeem.grant_id)
            if entry is None:
                return GrantRedeemResult(
                    redeemed=False,
                    reason="unknown_grant",
                    grant_id=redeem.grant_id,
                )
            if entry.revoked:
                return GrantRedeemResult(
                    redeemed=False,
                    reason="grant_revoked",
                    grant_id=redeem.grant_id,
                )
            if entry.redeemed:
                return GrantRedeemResult(
                    redeemed=False,
                    reason="grant_already_redeemed",
                    grant_id=redeem.grant_id,
                )
            runtime = self.runtimes.get(redeem.runtime_id)
            if runtime is None or runtime.status != "active":
                return GrantRedeemResult(
                    redeemed=False,
                    reason="runtime_not_active",
                    grant_id=redeem.grant_id,
                )
            g = entry.grant
            if (
                g.executor_id != redeem.executor_id
                or g.runtime_id != redeem.runtime_id
                or g.tool_id != redeem.tool_id
                or g.operation != redeem.operation
                or (redeem.workspace is not None and g.workspace != redeem.workspace)
                or (redeem.destination is not None and g.destination != redeem.destination)
                or (redeem.trace_id is not None and g.trace_id != redeem.trace_id)
            ):
                return GrantRedeemResult(
                    redeemed=False,
                    reason="grant_binding_mismatch",
                    grant_id=redeem.grant_id,
                )
            if g.argument_digest != redeem.actual_argument_digest:
                return GrantRedeemResult(
                    redeemed=False,
                    reason="argument_digest_mismatch",
                    grant_id=redeem.grant_id,
                )
            expires_at = datetime.fromisoformat(g.expires_at)
            if datetime.now(timezone.utc) > expires_at:
                return GrantRedeemResult(
                    redeemed=False,
                    reason="grant_expired",
                    grant_id=redeem.grant_id,
                )

            entry.redeemed = True
            return GrantRedeemResult(
                redeemed=True,
                reason="redeemed",
                grant_id=redeem.grant_id,
            )

    def record_outcome(self, outcome: ActionOutcomeRecord) -> bool:
        self._check_available()
        with self._lock:
            self.outcomes.append(outcome)
        return True

    def get_snapshot(self) -> dict[str, Any]:
        self._check_available()
        with self._lock:
            return {
                "mode": "mock",
                "service_id": self.service_id,
                "contract_version": self.contract_version,
                "runtimes": {
                    rid: {"logical_id": r.logical_id, "status": r.status}
                    for rid, r in self.runtimes.items()
                },
                "edge_requests_count": len(self.edge_history),
                "outcomes_count": len(self.outcomes),
            }

    def close(self) -> None:
        """No network resources to release for mock client."""


class HttpSentinelAgentClient(SecurityClient):
    """Typed HTTP client for SentinelAgent verified HTTP endpoints and Service Contract v1."""

    def __init__(
        self,
        base_url: str,
        *,
        api_token: str | None = None,
        sender_secret: str | None = None,
        runtime_secrets: Mapping[str, str] | None = None,
        expected_service_id: str = "sentinelagent",
        connect_timeout_sec: float = 1.0,
        decision_timeout_sec: float = 3.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.expected_service_id = expected_service_id
        self._sender_secret = sender_secret.encode("utf-8") if sender_secret else None
        self._runtime_secrets: dict[str, bytes] = {
            k: v.encode("utf-8")
            for k, v in (runtime_secrets or {}).items()
            if isinstance(k, str) and isinstance(v, str) and len(v) >= 16
        }

        headers: dict[str, str] = {"Accept": "application/json"}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"

        parsed = urlparse(self.base_url)
        is_loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        timeout = httpx.Timeout(decision_timeout_sec, connect=connect_timeout_sec)
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=headers,
            timeout=timeout,
            transport=transport,
            trust_env=not is_loopback,
        )

    def close(self) -> None:
        self._client.close()

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        caller_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        req_kwargs: dict[str, Any] = {}
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            extra_headers = {"Content-Type": "application/json"}
            if caller_id is not None:
                secret = self._runtime_secrets.get(caller_id)
                if secret is None:
                    raise SecurityIdentityMismatchError(
                        f"Missing runtime caller credential for '{caller_id}'"
                    )
                ts = utc_now_iso()
                nonce = uuid4().hex
                sig = compute_caller_signature(
                    method=method,
                    path=path,
                    caller_id=caller_id,
                    timestamp=ts,
                    nonce=nonce,
                    body_bytes=body_bytes,
                    secret=secret,
                )
                extra_headers.update(
                    {
                        "X-Sentinel-Caller-Id": caller_id,
                        "X-Sentinel-Caller-Timestamp": ts,
                        "X-Sentinel-Caller-Nonce": nonce,
                        "X-Sentinel-Caller-Signature": sig,
                    }
                )
            req_kwargs["content"] = body_bytes
            req_kwargs["headers"] = extra_headers

        try:
            resp = self._client.request(method, path, **req_kwargs)
        except httpx.RequestError as exc:
            raise SecurityServiceUnavailableError(
                f"SentinelAgent request failed ({type(exc).__name__})"
            ) from exc

        try:
            data = resp.json()
        except ValueError as exc:
            raise SecurityServiceUnavailableError(
                f"SentinelAgent returned non-JSON response (status={resp.status_code})"
            ) from exc

        if not isinstance(data, dict):
            raise SecurityServiceUnavailableError("SentinelAgent response must be a JSON object")
        return resp.status_code, data

    def health(self) -> ServiceHealth:
        status, data = self._request_json("GET", "/health")
        if status >= 500 or not data.get("status"):
            raise SecurityServiceUnavailableError(f"Unhealthy SentinelAgent status: {status}")
        service_name = str(data.get("service", ""))
        if (
            self.expected_service_id
            and service_name
            and self.expected_service_id not in service_name
        ):
            raise SecurityIdentityMismatchError(
                f"Unexpected service identity '{service_name}', expected '{self.expected_service_id}'"
            )
        return ServiceHealth(
            healthy=status == 200 and data.get("status") == "ok",
            service=service_name or "unknown",
            status_code=status,
            detail=str(data.get("status")),
        )

    def capabilities(self) -> ServiceCapabilities:
        status, data = self._request_json("GET", "/api/v1/security/capabilities")
        if status == 404:
            # Running against audited SentinelAgent 0f46093 without v1 adapter routes yet.
            health = self.health()
            return ServiceCapabilities(
                service_id=self.expected_service_id,
                contract_version="1.0",
                supported_contract_versions=["1.0"],
                enabled_operations=["check_edge"],
                enforcement_ready=health.healthy,
                policy_revision="edge-only",
                supports_v1_actions=False,
            )
        if status >= 500:
            raise SecurityServiceUnavailableError(f"Capabilities failed with status {status}")
        if status in (401, 403):
            raise SecurityDeniedError(
                f"Capabilities rejected with status {status} "
                "(verify PERSONAL_AI_SENTINEL_API_TOKEN matches SentinelAgent SENTINEL_API_TOKEN)"
            )
        if status != 200:
            raise SecurityClientError(f"Capabilities rejected with status {status}")

        caps = ServiceCapabilities.model_validate(data)
        if caps.service_id != self.expected_service_id:
            raise SecurityIdentityMismatchError(
                f"Service ID mismatch: got '{caps.service_id}', expected '{self.expected_service_id}'"
            )
        major = caps.contract_version.split(".", 1)[0]
        if major != "1":
            raise UnsupportedContractVersionError(
                f"Unsupported contract major version '{caps.contract_version}'"
            )
        return caps

    def check_edge(self, request: SentinelEdgeRequest) -> SentinelEdgeResponse:
        req = request
        if req.sender_token is None and self._sender_secret is not None:
            token = compute_sentinel_sender_token(req, self._sender_secret)
            req = req.model_copy(update={"sender_token": token})

        status, data = self._request_json(
            "POST",
            "/api/edge-requests",
            json_body=req.model_dump(mode="json"),
        )
        if status in (401, 403):
            raise SecurityDeniedError(data.get("error", "unauthorized"))
        if status >= 500:
            raise SecurityServiceUnavailableError(f"Edge request failed with status {status}")
        if status not in (200, 202):
            raise SecurityClientError(f"Edge request error status={status}: {data.get('error')}")
        return SentinelEdgeResponse.model_validate(data)

    def deliver_message(self, request: DeliverMessageRequest) -> DeliverMessageResult:
        caps = self.capabilities()
        if not caps.supports_v1_actions or "deliver_message" not in caps.enabled_operations:
            raise UnsupportedContractVersionError(
                "Connected SentinelAgent endpoint does not advertise v1 deliver_message capability"
            )
        status, data = self._request_json(
            "POST",
            "/api/v1/security/deliver",
            json_body=request.model_dump(mode="json"),
            caller_id=request.source_runtime_id,
        )
        if status in (401, 403):
            raise SecurityDeniedError(data.get("error", "unauthorized"))
        if status >= 500:
            raise SecurityServiceUnavailableError(f"deliver_message failed with status {status}")
        if status not in (200, 202):
            raise SecurityClientError(f"deliver_message rejected status={status}")
        return DeliverMessageResult.model_validate(data)

    def authorize_action(self, intent: AuthorizeActionIntent) -> ActionDecisionResponse:
        caps = self.capabilities()
        if not caps.supports_v1_actions or "authorize_action" not in caps.enabled_operations:
            raise UnsupportedContractVersionError(
                "Connected SentinelAgent endpoint does not advertise v1 authorize_action capability"
            )
        if not caps.enforcement_ready:
            raise SecurityServiceUnavailableError("SentinelAgent enforcement is not ready")
        status, data = self._request_json(
            "POST",
            "/api/v1/security/authorize",
            json_body=intent.model_dump(mode="json"),
            caller_id=intent.runtime_id,
        )
        if status in (401, 403):
            raise SecurityDeniedError(data.get("error", "unauthorized"))
        if status >= 500:
            raise SecurityServiceUnavailableError(f"authorize_action failed with status {status}")
        if status not in (200, 202):
            raise SecurityClientError(f"authorize_action error status={status}")
        return ActionDecisionResponse.model_validate(data)

    def redeem_grant(self, redeem: GrantRedeemRequest) -> GrantRedeemResult:
        status, data = self._request_json(
            "POST",
            "/api/v1/security/grants/redeem",
            json_body=redeem.model_dump(mode="json"),
            caller_id=redeem.executor_id,
        )
        if status == 404:
            raise UnsupportedContractVersionError(
                "Connected SentinelAgent endpoint does not support v1 grant redemption"
            )
        if status >= 500:
            raise SecurityServiceUnavailableError(f"redeem_grant failed with status {status}")
        if status != 200:
            return GrantRedeemResult(
                redeemed=False,
                reason=str(data.get("reason") or data.get("error") or f"status_{status}"),
                grant_id=redeem.grant_id,
            )
        return GrantRedeemResult.model_validate(data)

    def record_outcome(self, outcome: ActionOutcomeRecord) -> bool:
        status, data = self._request_json(
            "POST",
            "/api/v1/security/outcomes",
            json_body=outcome.model_dump(mode="json"),
            caller_id=outcome.runtime_id,
        )
        if status == 404:
            raise UnsupportedContractVersionError(
                "Connected SentinelAgent endpoint does not support v1 outcome recording"
            )
        if status >= 500:
            raise SecurityServiceUnavailableError(f"record_outcome failed with status {status}")
        return status in (200, 202) and bool(data.get("recorded", True))

    def get_snapshot(self) -> dict[str, Any]:
        status, data = self._request_json("GET", "/api/snapshot")
        if status in (401, 403):
            raise SecurityDeniedError(data.get("error", "unauthorized"))
        if status >= 500:
            raise SecurityServiceUnavailableError(f"Snapshot unavailable: {status}")
        if status != 200:
            raise SecurityClientError(f"Snapshot failed with status {status}")
        return data

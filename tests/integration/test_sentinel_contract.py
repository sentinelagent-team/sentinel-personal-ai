"""Contract tests for SentinelAgent HTTP and Mock security adapters."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from personal_ai.integrations.sentinelagent.client import (
    HttpSentinelAgentClient,
    MockSentinelAgentClient,
    SecurityIdentityMismatchError,
    SecurityServiceUnavailableError,
    UnsupportedContractVersionError,
)
from personal_ai.schemas.security import (
    ActionDecision,
    AuthorizeActionIntent,
    EdgeDecision,
    GrantRedeemRequest,
    OperatorApprovalProof,
    SentinelEdgeRequest,
    compute_canonical_digest,
    compute_sentinel_sender_token,
)
from personal_ai.security.operator_signing import OperatorApprovalSigner


def test_http_client_handles_accepted_true_with_edge_deny() -> None:
    captured_bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/edge-requests":
            body = json.loads(request.content.decode("utf-8"))
            captured_bodies.append(body)
            return httpx.Response(
                202,
                json={
                    "accepted": True,
                    "request_id": body["request_id"],
                    "edge_id": body["edge_id"],
                    "decision": "DENY",
                    "reason": "target_quarantined",
                    "event_queued": True,
                },
            )
        return httpx.Response(404, json={"error": "not_found"})

    secret = "0123456789abcdef0123456789abcdef"
    client = HttpSentinelAgentClient(
        "http://sentinel.local",
        api_token="reader-tok",
        sender_secret=secret,
        transport=httpx.MockTransport(handler),
    )

    req = SentinelEdgeRequest(
        request_id="req-1",
        trace_id="trace-1",
        edge_id="command-centre->computer-agent",
        source_runtime_id="runtime-command-centre",
        target_runtime_id="runtime-computer-agent",
        action="delegate",
        requested_permission="computer.write",
    )
    resp = client.check_edge(req)
    assert resp.accepted is True
    assert resp.decision == EdgeDecision.DENY
    assert resp.reason == "target_quarantined"
    assert len(captured_bodies) == 1
    expected_token = compute_sentinel_sender_token(req, secret.encode("utf-8"))
    assert captured_bodies[0]["sender_token"] == expected_token
    client.close()


def test_http_client_detects_identity_mismatch_and_unsupported_version() -> None:
    def mismatch_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/security/capabilities":
            return httpx.Response(
                200,
                json={
                    "service_id": "other-service",
                    "contract_version": "1.0",
                    "supported_contract_versions": ["1.0"],
                    "enabled_operations": ["check_edge", "authorize_action"],
                    "enforcement_ready": True,
                    "supports_v1_actions": True,
                },
            )
        return httpx.Response(200, json={"status": "ok", "service": "other-service"})

    client = HttpSentinelAgentClient(
        "http://sentinel.local",
        expected_service_id="sentinelagent",
        transport=httpx.MockTransport(mismatch_handler),
    )
    with pytest.raises(SecurityIdentityMismatchError):
        client.capabilities()
    client.close()

    def version_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/security/capabilities":
            return httpx.Response(
                200,
                json={
                    "service_id": "sentinelagent",
                    "contract_version": "2.0",
                    "supported_contract_versions": ["2.0"],
                    "enabled_operations": ["authorize_action"],
                    "enforcement_ready": True,
                    "supports_v1_actions": True,
                },
            )
        return httpx.Response(200, json={"status": "ok", "service": "sentinelagent-dashboard"})

    v2_client = HttpSentinelAgentClient(
        "http://sentinel.local",
        expected_service_id="sentinelagent",
        transport=httpx.MockTransport(version_handler),
    )
    with pytest.raises(UnsupportedContractVersionError):
        v2_client.capabilities()
    v2_client.close()


def test_http_client_fails_closed_on_service_outage_and_edge_only_v1_calls() -> None:
    def outage_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    outage_client = HttpSentinelAgentClient(
        "http://sentinel.local",
        transport=httpx.MockTransport(outage_handler),
    )
    with pytest.raises(SecurityServiceUnavailableError):
        outage_client.health()
    outage_client.close()

    # Connected to audited SentinelAgent 0f46093 (has /health + /api/edge-requests, lacks v1 routes)
    def edge_only_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "service": "sentinelagent-dashboard"})
        return httpx.Response(404, json={"error": "not_found"})

    edge_only = HttpSentinelAgentClient(
        "http://sentinel.local",
        transport=httpx.MockTransport(edge_only_handler),
    )
    caps = edge_only.capabilities()
    assert caps.supports_v1_actions is False
    intent = AuthorizeActionIntent(
        intent_id="int-1",
        task_id="task-1",
        trace_id="trace-1",
        runtime_id="runtime-computer-agent",
        executor_id="runtime-executor",
        tool_id="write_file",
        operation="write",
        argument_digest=compute_canonical_digest({"path": "a.py"}),
        nonce="n-1",
    )
    with pytest.raises(UnsupportedContractVersionError):
        edge_only.authorize_action(intent)
    edge_only.close()


def test_mock_security_client_grant_lifecycle_and_fail_closed_checks() -> None:
    client = MockSentinelAgentClient(grant_ttl_sec=30.0)
    digest = compute_canonical_digest({"path": "TaskManager/app.py", "content": "print(1)"})

    # Quarantined runtime cannot authorize
    client.quarantine_runtime("runtime-computer-agent")
    denied = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="int-q",
            task_id="t1",
            trace_id="tr1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="write_file",
            operation="write",
            argument_digest=digest,
            nonce="n-q",
        )
    )
    assert denied.decision == ActionDecision.DENY

    # Reactivate runtime, authorize normal write, redeem once, fail replay
    client.runtimes["runtime-computer-agent"].status = "active"
    allowed = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="int-ok",
            task_id="t1",
            trace_id="tr1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="write_file",
            operation="write",
            argument_digest=digest,
            nonce="n-ok",
        )
    )
    assert allowed.decision == ActionDecision.ALLOW
    assert allowed.grant is not None

    # Argument tampering must fail grant redemption
    bad_redeem = client.redeem_grant(
        GrantRedeemRequest(
            grant_id=allowed.grant.grant_id,
            executor_id="runtime-executor",
            runtime_id="runtime-computer-agent",
            tool_id="write_file",
            operation="write",
            actual_argument_digest=compute_canonical_digest({"path": "evil.py"}),
        )
    )
    assert bad_redeem.redeemed is False
    assert bad_redeem.reason == "argument_digest_mismatch"

    # Valid redemption succeeds once, second attempt fails
    good_redeem = client.redeem_grant(
        GrantRedeemRequest(
            grant_id=allowed.grant.grant_id,
            executor_id="runtime-executor",
            runtime_id="runtime-computer-agent",
            tool_id="write_file",
            operation="write",
            actual_argument_digest=digest,
        )
    )
    assert good_redeem.redeemed is True

    replay_redeem = client.redeem_grant(
        GrantRedeemRequest(
            grant_id=allowed.grant.grant_id,
            executor_id="runtime-executor",
            runtime_id="runtime-computer-agent",
            tool_id="write_file",
            operation="write",
            actual_argument_digest=digest,
        )
    )
    assert replay_redeem.redeemed is False
    assert replay_redeem.reason == "grant_already_redeemed"

    # Simulated outage fails closed
    client.simulate_outage = True
    with pytest.raises(SecurityServiceUnavailableError):
        client.health()
    client.simulate_outage = False

    # Force expired grant check
    expired_auth = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="int-exp",
            task_id="t1",
            trace_id="tr1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="write_file",
            operation="write",
            argument_digest=digest,
            nonce="n-exp",
        )
    )
    assert expired_auth.grant is not None
    client._grants[expired_auth.grant.grant_id].grant = expired_auth.grant.model_copy(
        update={"expires_at": (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()}
    )
    exp_redeem = client.redeem_grant(
        GrantRedeemRequest(
            grant_id=expired_auth.grant.grant_id,
            executor_id="runtime-executor",
            runtime_id="runtime-computer-agent",
            tool_id="write_file",
            operation="write",
            actual_argument_digest=digest,
        )
    )
    assert exp_redeem.redeemed is False
    assert exp_redeem.reason == "grant_expired"


def test_mock_security_client_enforces_ed25519_operator_approval_proofs() -> None:
    signer = OperatorApprovalSigner(Ed25519PrivateKey.generate(), key_id="op-k1")
    wrong_signer = OperatorApprovalSigner(Ed25519PrivateKey.generate(), key_id="op-k1")
    client = MockSentinelAgentClient(trusted_operator_keys=signer.public_key_mapping())
    dig = compute_canonical_digest({"tool": "delete_file", "operation": "delete_file", "target": "a.txt", "arguments": {"path": "a.txt"}})

    # Arbitrary non-empty approval_reference without Ed25519 proof fails closed
    no_sig = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="i-nosig",
            task_id="t-1",
            trace_id="tr-1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="delete_file",
            operation="delete_file",
            argument_digest=dig,
            nonce="n-1",
            approval_reference="fake-apr",
            approval_digest=dig,
        )
    )
    assert no_sig.decision == ActionDecision.DENY
    assert no_sig.reason == "operator_approval_missing_signature"

    now = datetime.now(timezone.utc)
    bad_proof = wrong_signer.sign_approval(
        approval_id="apr-bad",
        task_id="t-1",
        step_id="s-1",
        trace_id="tr-1",
        runtime_id="runtime-computer-agent",
        executor_id="runtime-executor",
        tool_id="delete_file",
        operation="delete_file",
        argument_digest=dig,
        issued_at=now.isoformat(),
        expires_at=(now + timedelta(minutes=10)).isoformat(),
    )
    bad_res = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="i-bad",
            task_id="t-1",
            trace_id="tr-1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="delete_file",
            operation="delete_file",
            argument_digest=dig,
            nonce="n-2",
            approval_reference="apr-bad",
            approval_digest=dig,
            approval_proof=OperatorApprovalProof.model_validate(bad_proof),
        )
    )
    assert bad_res.decision == ActionDecision.DENY
    assert bad_res.reason == "operator_approval_invalid_signature"

    good_proof = signer.sign_approval(
        approval_id="apr-good",
        task_id="t-1",
        step_id="s-1",
        trace_id="tr-1",
        runtime_id="runtime-computer-agent",
        executor_id="runtime-executor",
        tool_id="delete_file",
        operation="delete_file",
        argument_digest=dig,
        issued_at=now.isoformat(),
        expires_at=(now + timedelta(minutes=10)).isoformat(),
    )
    good_res = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="i-good",
            task_id="t-1",
            trace_id="tr-1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="delete_file",
            operation="delete_file",
            argument_digest=dig,
            nonce="n-3",
            approval_reference="apr-good",
            approval_digest=dig,
            approval_proof=OperatorApprovalProof.model_validate(good_proof),
        )
    )
    assert good_res.decision == ActionDecision.ALLOW and good_res.grant is not None

    replay_res = client.authorize_action(
        AuthorizeActionIntent(
            intent_id="i-rep",
            task_id="t-1",
            trace_id="tr-1",
            runtime_id="runtime-computer-agent",
            executor_id="runtime-executor",
            tool_id="delete_file",
            operation="delete_file",
            argument_digest=dig,
            nonce="n-4",
            approval_reference="apr-good",
            approval_digest=dig,
            approval_proof=OperatorApprovalProof.model_validate(good_proof),
        )
    )
    assert replay_res.decision == ActionDecision.DENY
    assert replay_res.reason == "operator_approval_replayed"

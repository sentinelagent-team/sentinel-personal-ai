"""Base interface and shared grant-redemption contract for all specialized agents."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path

from personal_ai.integrations.computer.executor import (
    WorkspaceBoundaryError,
    resolve_step_paths_and_digest,
)
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


def verify_and_redeem_step(
    manifest: AgentManifest,
    step: PlannedStep,
    *,
    grant: ExecutionGrant | None,
    redeem_fn: Callable[..., GrantRedeemResult],
    allowed_workspaces: tuple[Path, ...] = (),
) -> ToolExecutionResult | None:
    """Validate runtime identity, canonical digest, workspace/destination bindings, and redeem grant.

    Returns ``None`` on success, or a fail-closed ``ToolExecutionResult`` on any mismatch.
    """
    if step.tool_name not in manifest.permitted_tools:
        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message=f"Tool '{step.tool_name}' is not permitted for {manifest.logical_id}",
        )
    if grant is None:
        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message="Missing SentinelAgent ExecutionGrant (fail-closed)",
        )
    if grant.runtime_id != manifest.runtime_id:
        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message=f"Grant runtime mismatch: expected '{manifest.runtime_id}', got '{grant.runtime_id}'",
        )
    try:
        _, actual_digest, ws_root, resolved_dest = resolve_step_paths_and_digest(
            tool_name=step.tool_name,
            operation=step.operation,
            target_resource=step.target_resource,
            arguments=step.arguments,
            allowed_workspaces=allowed_workspaces,
        )
    except WorkspaceBoundaryError as exc:
        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message=f"Workspace boundary blocked: {exc}",
        )

    if grant.workspace is not None:
        if ws_root is None:
            ws_root = grant.workspace
            resolved_dest = grant.destination
        elif ws_root != grant.workspace:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message="Workspace mismatch against SentinelAgent grant",
            )
        if grant.destination is not None and resolved_dest != grant.destination:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message="Destination mismatch against SentinelAgent grant",
            )

    try:
        red = redeem_fn(
            grant,
            actual_digest,
            workspace=ws_root,
            destination=resolved_dest,
        )
    except TypeError:
        red = redeem_fn(grant, actual_digest)

    if not red.redeemed:
        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message=f"Grant redemption rejected: {red.reason}",
        )
    return None


class BaseAgent(ABC):
    """Contract enforced across all specialized Personal AI agents."""

    manifest: AgentManifest

    @abstractmethod
    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 15.0,
    ) -> ToolExecutionResult:
        """Execute a single SentinelAgent-authorized step using its bound ExecutionGrant."""

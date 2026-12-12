"""Personal Computer Agent — first fully working specialized agent."""

from __future__ import annotations

from collections.abc import Callable

from personal_ai.agents.base.agent import BaseAgent
from personal_ai.integrations.computer.executor import WindowsWorkspaceExecutor
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


class PersonalComputerAgent(BaseAgent):
    """Executes authorized workspace, project, documentation, test, and app steps."""

    def __init__(self, manifest: AgentManifest, executor: WindowsWorkspaceExecutor) -> None:
        self.manifest = manifest
        self._executor = executor

    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[[ExecutionGrant, str], GrantRedeemResult],
        timeout_sec: float = 20.0,
    ) -> ToolExecutionResult:
        if step.tool_name not in self.manifest.permitted_tools:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=f"Tool '{step.tool_name}' is not permitted for {self.manifest.logical_id}",
            )
        return self._executor.execute_tool(
            tool_name=step.tool_name,
            operation=step.operation,
            target_resource=step.target_resource,
            arguments=step.arguments,
            grant=grant,
            redeem_fn=redeem_fn,
            timeout_sec=timeout_sec,
        )

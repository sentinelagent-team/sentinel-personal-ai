"""Agent identity, manifest, capability, and execution result schemas."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AgentStatus(str, Enum):
    REGISTERED = "registered"
    ACTIVE = "active"
    SUSPICIOUS = "suspicious"
    QUARANTINED = "quarantined"
    DISABLED = "disabled"
    PLANNED = "planned"


class AgentManifest(BaseModel):
    logical_id: str
    runtime_id: str
    display_name: str
    role: str
    version: str = "0.1.0"
    implemented: bool = False
    status: AgentStatus = AgentStatus.PLANNED
    capabilities: list[str] = Field(default_factory=list)
    permitted_tools: list[str] = Field(default_factory=list)
    allowed_peers: list[str] = Field(default_factory=list)
    notes: str | None = None


class ToolDefinition(BaseModel):
    tool_id: str
    version: str = "1.0"
    description: str
    required_permission: str
    side_effecting: bool = False
    requires_approval_by_default: bool = False
    timeout_sec: float = 15.0
    allowed_agent_roles: list[str] = Field(default_factory=list)


class ToolExecutionResult(BaseModel):
    success: bool
    verified: bool = False
    tool_id: str
    output: dict[str, Any] = Field(default_factory=dict)
    verification_detail: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
    duration_ms: int = 0

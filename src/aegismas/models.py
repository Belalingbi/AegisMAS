"""Strict zero-trust data models for AegisMAS (Pydantic v2, extra='forbid')."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AgentRole(str, Enum):
    ORCHESTRATOR = "orchestrator"
    RESEARCHER = "researcher"
    CODER = "coder"
    AUDITOR = "auditor"
    POLICY_GATE = "policy_gate"


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"


class TrustLevel(str, Enum):
    VERIFIED = "verified"
    UNTRUSTED = "untrusted"


class PayloadFlag(str, Enum):
    PROMPT_INJECTION_SUSPECTED = "prompt_injection_suspected"
    PII_DETECTED = "pii_detected"
    SECRET_DETECTED = "secret_detected"
    UNTRUSTED_SOURCE = "untrusted_source"


class ActionType(str, Enum):
    DELEGATE = "delegate"
    TOOL_CALL = "tool_call"


class DelegationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str = Field(..., min_length=1, max_length=8192)
    constraints: list[str] = Field(default_factory=list, max_length=20)
    context_refs: list[str] = Field(default_factory=list, max_length=50)


class AgentEnvelope(BaseModel):
    """Strict inter-agent message envelope matching schemas/envelope.schema.json."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str = Field(..., min_length=8, max_length=128, pattern=r"^[a-zA-Z0-9_-]+$")
    run_id: str = Field(..., min_length=4, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    tenant_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    spiffe_id: str = Field(
        ...,
        pattern=r"^spiffe://[a-zA-Z0-9._-]+/ns/[a-zA-Z0-9_-]+/sa/[a-zA-Z0-9_-]+$",
    )
    source_agent: AgentRole
    target_agent: AgentRole
    action_type: ActionType = ActionType.DELEGATE
    hop_count: int = Field(..., ge=0, le=1)
    data_classification: DataClassification = DataClassification.INTERNAL
    vault_lease_valid: bool = True
    payload: DelegationPayload
    payload_flags: list[PayloadFlag] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("action_type")
    @classmethod
    def must_be_delegate(cls, v: ActionType) -> ActionType:
        if v != ActionType.DELEGATE:
            raise ValueError("AgentEnvelope action_type must be 'delegate'")
        return v


class MCPToolCall(BaseModel):
    """Strict MCP tool call request matching schemas/mcp_call.schema.json."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str = Field(..., min_length=8, max_length=128, pattern=r"^[a-zA-Z0-9_-]+$")
    run_id: str = Field(..., min_length=4, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    tenant_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    spiffe_id: str = Field(
        ...,
        pattern=r"^spiffe://[a-zA-Z0-9._-]+/ns/[a-zA-Z0-9_-]+/sa/[a-zA-Z0-9_-]+$",
    )
    source_agent: AgentRole
    action_type: ActionType = ActionType.TOOL_CALL
    tool: str = Field(..., pattern=r"^mcp\.[a-z0-9_]+\.[a-z0-9_]+$")
    hop_count: int = Field(..., ge=0, le=1)
    data_classification: DataClassification = DataClassification.INTERNAL
    egress_external: bool = False
    vault_lease_valid: bool = True
    hitl_token: str | None = Field(default=None, max_length=2048)
    arguments: dict[str, Any] = Field(default_factory=dict)
    payload_flags: list[PayloadFlag] = Field(default_factory=list)

    @field_validator("action_type")
    @classmethod
    def must_be_tool_call(cls, v: ActionType) -> ActionType:
        if v != ActionType.TOOL_CALL:
            raise ValueError("MCPToolCall action_type must be 'tool_call'")
        return v


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow: bool = False
    require_hitl: bool = False
    reason: str = "default_deny"
    evaluated_by: str = "python_fail_closed"

"""Strict Pydantic v2 data models and inter-service contracts for Airlock."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class SchemaStatus(str, Enum):
    MATCH = "MATCH"
    DRIFT_DETECTED = "DRIFT_DETECTED"
    UNPINNED = "UNPINNED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class TaintState(str, Enum):
    CLEAN = "CLEAN"
    TAINTED_INPUT = "TAINTED_INPUT"
    SENSITIVE_READ = "SENSITIVE_READ"
    HIGH_RISK = "HIGH_RISK"
    COMPROMISED = "COMPROMISED"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    GHOST_ROUTE = "GHOST_ROUTE"


class JsonRpcRequest(BaseModel):
    """MCP JSON-RPC 2.0 request envelope."""

    model_config = ConfigDict(extra="allow")

    jsonrpc: str = "2.0"
    id: int | str | None = None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class JsonRpcError(BaseModel):
    """MCP JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: Any | None = None


class JsonRpcResponse(BaseModel):
    """MCP JSON-RPC 2.0 response envelope."""

    jsonrpc: str = "2.0"
    id: int | str | None = None
    result: Any | None = None
    error: JsonRpcError | None = None


class TelemetryEvent(BaseModel):
    """Handoff telemetry event emitted to live subscribers and JSONL sink."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    )
    agent_id: str
    tool_name: str
    schema_status: SchemaStatus
    taint_state: TaintState
    decision: Decision
    latency_ms: float = Field(ge=0.0)
    request_id: str = ""
    reason: str = ""
    ghost_tool_used: bool = False
    onnx_score: float | None = None
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    inference_ms: float | None = Field(default=None, ge=0.0)
    obfuscation_flags: list[str] = Field(default_factory=list)
    flagged_spans: list[dict[str, Any]] = Field(default_factory=list)


class OnnxEvalRequest(BaseModel):
    """Contract sent to the local ONNX inference endpoint."""

    request_id: str
    agent_id: str
    tool_name: str
    taint_state: TaintState
    arguments: dict[str, Any] = Field(default_factory=dict)
    direction: str = "request"


class OnnxEvalResponse(BaseModel):
    """Response received from the local ONNX inference endpoint."""

    request_id: str
    risk_score: float = Field(ge=0.0, le=1.0)
    label: str = "BENIGN"
    should_deceive: bool = False
    inference_ms: float = 0.0
    model_version: str = "onnx-v1"
    obfuscation_flags: list[str] = Field(default_factory=list)
    flagged_spans: list[dict[str, Any]] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    """Result from OPA/Rego stateful taint evaluation."""

    action: Decision
    next_taint: TaintState
    reason: str


class IdentityClaims(BaseModel):
    """Verified agent capability claims from Identity Broker."""

    agent_id: str
    allowed_tools: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    expires_at: int | None = None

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

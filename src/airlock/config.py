"""Configuration settings for the Airlock runtime plane."""

from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel, Field


class AirlockConfig(BaseModel):
    """Runtime configuration loaded from environment variables or defaults."""

    host: str = Field(default_factory=lambda: os.getenv("AIRLOCK_HOST", "127.0.0.1"))
    port: int = Field(default_factory=lambda: int(os.getenv("AIRLOCK_PORT", "8080")))
    strict_pinning: bool = Field(
        default_factory=lambda: os.getenv("AIRLOCK_STRICT_PINNING", "true").lower() == "true"
    )
    allow_tofu: bool = Field(
        default_factory=lambda: os.getenv("AIRLOCK_ALLOW_TOFU", "false").lower() == "true"
    )
    pin_manifest_path: Path | None = Field(
        default_factory=lambda: (
            Path(p) if (p := os.getenv("AIRLOCK_PIN_MANIFEST")) else None
        )
    )
    upstream_mcp_url: str | None = Field(
        default_factory=lambda: os.getenv("AIRLOCK_UPSTREAM_MCP_URL")
    )
    onnx_url: str | None = Field(default_factory=lambda: os.getenv("AIRLOCK_ONNX_URL"))
    onnx_timeout_ms: float = Field(
        default_factory=lambda: float(os.getenv("AIRLOCK_ONNX_TIMEOUT_MS", "15.0"))
    )
    onnx_threshold: float = Field(
        default_factory=lambda: float(os.getenv("AIRLOCK_ONNX_THRESHOLD", "0.75"))
    )
    opa_url: str | None = Field(default_factory=lambda: os.getenv("AIRLOCK_OPA_URL"))
    identity_secret: str | None = Field(
        default_factory=lambda: os.getenv("AIRLOCK_IDENTITY_SECRET")
    )
    broker_signing_secret: str | None = Field(
        default_factory=lambda: os.getenv("AIRLOCK_BROKER_SECRET")
    )
    admin_token: str | None = Field(
        default_factory=lambda: os.getenv("AIRLOCK_ADMIN_TOKEN")
    )
    require_auth: bool = Field(
        default_factory=lambda: os.getenv("AIRLOCK_REQUIRE_AUTH", "false").lower() == "true"
    )
    compliance_reporting_entity: str = Field(
        default_factory=lambda: os.getenv(
            "AIRLOCK_REPORTING_ENTITY", "Airlock Protected Enterprise Tenant"
        )
    )
    telemetry_log_path: Path = Field(
        default_factory=lambda: Path(
            os.getenv("AIRLOCK_TELEMETRY_LOG", "logs/airlock_telemetry.jsonl")
        )
    )
    telemetry_buffer_size: int = Field(
        default_factory=lambda: int(os.getenv("AIRLOCK_TELEMETRY_BUFFER", "1000"))
    )
    enable_ghost_tool: bool = Field(
        default_factory=lambda: os.getenv("AIRLOCK_GHOST_TOOL", "true").lower() == "true"
    )
    sandbox_enforce: bool = Field(
        default_factory=lambda: os.getenv("AIRLOCK_SANDBOX_ENFORCE", "true").lower() == "true"
    )

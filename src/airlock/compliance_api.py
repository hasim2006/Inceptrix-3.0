"""Standalone FastAPI surface for Policy, Ephemeral Broker, Canary & Compliance Export."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from airlock.auth.ephemeral_broker import BrokerError, EphemeralCredentialBroker
from airlock.compliance.exporter import ComplianceExporter, ExportMode, verify_signed_export
from airlock.compliance.mapper import ComplianceMapper
from airlock.deception.canary_listener import GhostCanaryListener

WEB_DIR = Path(__file__).resolve().parents[2] / "web"


class TokenIssueRequest(BaseModel):
    agent_id: str
    allowed_tools: list[str] = Field(default_factory=lambda: ["calculator_add", "read_secret"])
    ttl_seconds: int = 300


class TokenExchangeRequest(BaseModel):
    subject_token: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = 60


class TokenVerifyRequest(BaseModel):
    token: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    consume: bool = True


class CanaryMintRequest(BaseModel):
    agent_id: str
    tool_name: str
    family: str = "secret"
    session_id: str | None = None


class CanaryScanRequest(BaseModel):
    payload: Any
    observed_in_tool: str
    observed_channel: str = "mcp_outbound_call"


class ComplianceExportRequest(BaseModel):
    events: list[dict[str, Any]] = Field(default_factory=list)
    mode: ExportMode = ExportMode.AUDIT_DOSSIER
    reporting_entity: str = "Airlock Protected Enterprise Tenant"


def build_compliance_router(
    broker: EphemeralCredentialBroker | None = None,
    canary: GhostCanaryListener | None = None,
    exporter: ComplianceExporter | None = None,
) -> APIRouter:
    """Create APIRouter exposing Vaishnavi's Identity, Canary, and Compliance endpoints."""
    router = APIRouter(prefix="/api", tags=["compliance"])
    ephemeral_broker = broker or EphemeralCredentialBroker(
        signing_secret="airlock-dev-ephemeral-broker-secret-key"
    )
    canary_listener = canary or GhostCanaryListener()
    mapper = ComplianceMapper()
    signed_exporter = exporter or ComplianceExporter(mapper=mapper)

    @router.get("/compliance/mapping")
    async def get_control_mapping() -> dict[str, Any]:
        return mapper.raw_spec

    @router.post("/compliance/export")
    async def export_compliance_bundle(req: ComplianceExportRequest) -> dict[str, Any]:
        return signed_exporter.export(
            events=req.events,
            mode=req.mode,
            canary_alerts=canary_listener.list_alerts(),
            reporting_entity=req.reporting_entity,
        )

    @router.post("/compliance/verify")
    async def verify_bundle(bundle: dict[str, Any]) -> dict[str, bool]:
        return {"valid": verify_signed_export(bundle)}

    @router.post("/broker/subject")
    async def issue_subject(req: TokenIssueRequest) -> dict[str, str]:
        token = ephemeral_broker.issue_subject_token(
            agent_id=req.agent_id,
            allowed_tools=req.allowed_tools,
            ttl_seconds=req.ttl_seconds,
        )
        return {"subject_token": token}

    @router.post("/broker/exchange")
    async def exchange_token(req: TokenExchangeRequest) -> dict[str, Any]:
        try:
            bundle = ephemeral_broker.exchange_token(
                subject_token=req.subject_token,
                tool_name=req.tool_name,
                arguments=req.arguments,
                ttl_seconds=req.ttl_seconds,
            )
            return {
                "access_token": bundle.access_token,
                "token_type": bundle.token_type,
                "expires_in": bundle.expires_in,
                "scope": bundle.scope,
                "jti": bundle.jti,
                "intent_digest": bundle.intent_digest,
                "claims": bundle.claims,
            }
        except BrokerError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/broker/verify")
    async def verify_token(req: TokenVerifyRequest) -> dict[str, Any]:
        try:
            claims = ephemeral_broker.verify_intent_bound_token(
                token=req.token,
                tool_name=req.tool_name,
                arguments=req.arguments,
                consume=req.consume,
            )
            return {"valid": True, "claims": claims}
        except BrokerError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/canary/mint")
    async def mint_canary(req: CanaryMintRequest) -> dict[str, Any]:
        rec = canary_listener.mint_canary(
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            family=req.family,
            session_id=req.session_id,
        )
        return {
            "canary_id": rec.canary_id,
            "token_value": rec.token_value,
            "family": rec.family,
            "issued_at": rec.issued_at,
        }

    @router.post("/canary/scan")
    async def scan_canary(req: CanaryScanRequest) -> dict[str, Any]:
        alerts = canary_listener.scan_payload(
            payload=req.payload,
            observed_in_tool=req.observed_in_tool,
            observed_channel=req.observed_channel,
        )
        return {"triggered": len(alerts) > 0, "alerts": [a.to_dict() for a in alerts]}

    return router


def create_compliance_app() -> FastAPI:
    """Create a standalone FastAPI app serving the Compliance API and Airlock Web UI."""
    app = FastAPI(title="Airlock Policy & Compliance Control Plane", version="3.0.0")
    app.include_router(build_compliance_router())
    if WEB_DIR.exists():
        app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
    return app

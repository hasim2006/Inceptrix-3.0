"""FastAPI Control Plane router for Policy, Ephemeral Broker, Canary & Compliance Export."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, FastAPI, Header, HTTPException, Path as ApiPath, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from airlock.auth.ephemeral_broker import (
    RFC8693_GRANT_TYPE,
    BrokerError,
    EphemeralCredentialBroker,
)
from airlock.compliance.exporter import (
    ComplianceExporter,
    ExportMode,
    verify_signed_export_detail,
)
from airlock.compliance.mapper import ComplianceMapper
from airlock.deception.canary_listener import GhostCanaryListener
from airlock.deception.ghost_tool import GhostToolRouter
from airlock.models import Decision, SchemaStatus, TaintState, TelemetryEvent
from airlock.onnx.scorer import OfflineSemanticScorer
from airlock.policy.approvals import ApprovalManager
from airlock.policy.taint_engine import (
    EXFIL_SINKS,
    SENSITIVE_SOURCES,
    UNTRUSTED_SOURCES,
    TaintEngine,
)
from airlock.registry.schema_pinning import SchemaPinningRegistry
from airlock.scanner.repo_scanner import RepoRiskScanner
from airlock.telemetry.emitter import TelemetryEmitter

ROOT_DIR = Path(__file__).resolve().parents[3]
WEB_DIR = ROOT_DIR / "web"
TAINT_REGO_PATH = ROOT_DIR / "policies" / "airlock_taint.rego"
COMPLIANCE_REGO_PATH = ROOT_DIR / "policies" / "airlock_compliance.rego"


class TokenIssueRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    allowed_tools: list[str] = Field(
        default_factory=lambda: ["calculator_add", "read_secret"],
        min_length=1,
        max_length=64,
    )
    ttl_seconds: int = Field(default=300, ge=5, le=3600)


class TokenExchangeRequest(BaseModel):
    subject_token: str | None = Field(default=None, min_length=10, max_length=8192)
    agent_id: str | None = Field(default=None, min_length=1, max_length=128)
    allowed_tools: list[str] = Field(
        default_factory=lambda: ["calculator_add", "read_secret", "query_db"],
        min_length=1,
        max_length=64,
    )
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=60, ge=5, le=300)
    actor_agent_id: str | None = Field(default=None, max_length=128)
    max_uses: int = Field(default=1, ge=1, le=100)


class TokenVerifyRequest(BaseModel):
    token: str = Field(min_length=10, max_length=8192)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    consume: bool = True


class TokenRevokeRequest(BaseModel):
    jti: str = Field(min_length=1, max_length=128)


class CanaryMintRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(default="read_secret", min_length=1, max_length=128)
    family: str = Field(default="secret", min_length=1, max_length=32)
    session_id: str | None = Field(default=None, max_length=128)


class CanaryScanRequest(BaseModel):
    payload: Any
    observed_in_tool: str = Field(min_length=1, max_length=128)
    observed_channel: str = Field(default="mcp_outbound_call", min_length=1, max_length=64)


class ComplianceExportRequest(BaseModel):
    events: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    mode: ExportMode = ExportMode.AUDIT_DOSSIER
    reporting_entity: str = Field(
        default="Airlock Protected Enterprise Tenant",
        min_length=1,
        max_length=200,
    )


class ComplianceVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    signature: dict[str, Any] | None = None


class RegoEvaluateRequest(BaseModel):
    agent_id: str = Field(default="agent-alpha-01", min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    schema_status: SchemaStatus = SchemaStatus.MATCH
    onnx_score: float = Field(default=0.0, ge=0.0, le=1.0)
    arguments: dict[str, Any] = Field(default_factory=dict)


class RegoResetRequest(BaseModel):
    agent_id: str = Field(default="agent-alpha-01", min_length=1, max_length=128)


class InspectScoreRequest(BaseModel):
    payload: Any = ""
    text: str | None = Field(default=None, max_length=65536)
    tool_name: str = Field(default="", max_length=128)
    taint_state: TaintState = TaintState.CLEAN
    threshold: float = Field(default=0.75, ge=0.0, le=1.0)


class RepoScanRequest(BaseModel):
    mode: Literal["workspace", "config"] = "workspace"
    config_json: str | None = Field(default=None, max_length=262144)
    source_name: str = Field(default=".mcp.json", min_length=1, max_length=128)


class ApprovalCreateRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(
        default="High-risk action requires operator step-up approval",
        min_length=1,
        max_length=512,
    )
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    ttl_seconds: int = Field(default=300, ge=10, le=3600)


class ApprovalDecideRequest(BaseModel):
    approved: bool
    decided_by: str = Field(default="security-operator", min_length=1, max_length=128)
    note: str = Field(default="", max_length=512)


def _resolve_broker_secret() -> str:
    env_secret = os.getenv("AIRLOCK_BROKER_SECRET") or os.getenv("AIRLOCK_IDENTITY_SECRET")
    if env_secret and len(env_secret) >= 16:
        return env_secret
    return secrets.token_urlsafe(32)


def verify_admin_access(
    admin_token: str | None,
    require_auth: bool,
    authorization: str | None,
    x_airlock_admin: str | None,
) -> None:
    """Enforce bearer/admin token on mutating/minting endpoints when configured or required."""
    if not admin_token and not require_auth:
        return

    provided = x_airlock_admin
    if not provided and authorization:
        if authorization.lower().startswith("bearer "):
            provided = authorization[7:].strip()

    if not provided:
        raise HTTPException(status_code=401, detail="Admin bearer token required")
    if not admin_token or not hmac.compare_digest(provided, admin_token):
        raise HTTPException(status_code=403, detail="Invalid admin token")


def _infer_rego_rule(
    prev_taint: TaintState,
    tool_name: str,
    schema_status: SchemaStatus,
    onnx_score: float,
    onnx_threshold: float,
) -> str:
    if schema_status == SchemaStatus.DRIFT_DETECTED:
        return "rule_1_schema_drift"
    if schema_status == SchemaStatus.UNPINNED:
        return "rule_2_strict_unpinned"
    if prev_taint == TaintState.COMPROMISED:
        return "rule_3_compromised_trap"
    if (
        prev_taint in {TaintState.TAINTED_INPUT, TaintState.SENSITIVE_READ, TaintState.HIGH_RISK}
        and tool_name in EXFIL_SINKS
    ):
        return "rule_4_lethal_trifecta"
    if onnx_score >= onnx_threshold:
        return "rule_5_onnx_threshold"
    if tool_name in SENSITIVE_SOURCES and tool_name not in EXFIL_SINKS:
        return "rule_6_sensitive_read"
    if tool_name in UNTRUSTED_SOURCES:
        return "rule_7_untrusted_source"
    return "rule_8_clean_allow"


def build_compliance_router(
    broker: EphemeralCredentialBroker | None = None,
    canary: GhostCanaryListener | None = None,
    mapper: ComplianceMapper | None = None,
    exporter: ComplianceExporter | None = None,
    taint_engine: TaintEngine | None = None,
    telemetry: TelemetryEmitter | None = None,
    registry: SchemaPinningRegistry | None = None,
    ghost_router: GhostToolRouter | None = None,
    scorer: OfflineSemanticScorer | None = None,
    scanner: RepoRiskScanner | None = None,
    approvals: ApprovalManager | None = None,
    admin_token: str | None = None,
    require_auth: bool = False,
) -> APIRouter:
    """Create APIRouter exposing Identity Broker, Canary, Rego, Scanner, and Compliance APIs."""
    router = APIRouter(prefix="/api", tags=["compliance"])
    ephemeral_broker = broker or EphemeralCredentialBroker(signing_secret=_resolve_broker_secret())
    canary_listener = canary or GhostCanaryListener()
    compliance_mapper = mapper or ComplianceMapper()
    signed_exporter = exporter or ComplianceExporter(mapper=compliance_mapper)
    active_taint = taint_engine or TaintEngine()
    active_telemetry = telemetry or TelemetryEmitter()
    active_registry = registry or SchemaPinningRegistry()
    active_ghost = ghost_router or GhostToolRouter(canary_listener=canary_listener)
    active_scorer = scorer or OfflineSemanticScorer()
    active_scanner = scanner or RepoRiskScanner(scorer=active_scorer)
    active_approvals = approvals or ApprovalManager()

    @router.get("/compliance/mapping")
    async def get_control_mapping() -> dict[str, Any]:
        return compliance_mapper.raw_spec

    @router.post("/compliance/export")
    async def export_compliance_bundle(req: ComplianceExportRequest) -> dict[str, Any]:
        source_events = (
            req.events if req.events is not None else active_telemetry.recent(limit=500)
        )
        return signed_exporter.export(
            events=source_events,
            mode=req.mode,
            canary_alerts=canary_listener.list_alerts(),
            reporting_entity=req.reporting_entity,
        )

    @router.get("/compliance/public-key")
    async def get_signing_public_key() -> dict[str, str]:
        return {
            "algorithm": "Ed25519",
            "key_id": signed_exporter.key_id,
            "public_key_pem": signed_exporter.public_key_pem,
        }

    @router.post("/compliance/verify")
    async def verify_bundle(req: ComplianceVerifyRequest) -> dict[str, Any]:
        bundle = req.model_dump(mode="python")
        valid, reason = verify_signed_export_detail(
            bundle, trusted_public_key_pem=signed_exporter.public_key_pem
        )
        sig = bundle.get("signature") if isinstance(bundle.get("signature"), dict) else {}
        return {
            "valid": valid,
            "reason": reason,
            "key_id": sig.get("key_id"),
            "trusted_key_id": signed_exporter.key_id,
            "payload_sha256": sig.get("payload_sha256"),
        }

    @router.post("/broker/subject")
    async def issue_subject(
        req: TokenIssueRequest,
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, str]:
        verify_admin_access(admin_token, require_auth, authorization, x_airlock_admin)
        try:
            token = ephemeral_broker.issue_subject_token(
                agent_id=req.agent_id,
                allowed_tools=req.allowed_tools,
                ttl_seconds=req.ttl_seconds,
            )
            return {"subject_token": token}
        except BrokerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/broker/exchange")
    async def exchange_token(
        req: TokenExchangeRequest,
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> Any:
        subj_token = req.subject_token
        if subj_token is None:
            verify_admin_access(admin_token, require_auth, authorization, x_airlock_admin)
            if not req.agent_id:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "MISSING_SUBJECT_OR_AGENT",
                        "detail": "Either subject_token or agent_id is required",
                    },
                )
            try:
                subj_token = ephemeral_broker.issue_subject_token(
                    agent_id=req.agent_id,
                    allowed_tools=req.allowed_tools,
                    ttl_seconds=300,
                )
            except BrokerError as exc:
                return JSONResponse(
                    status_code=400,
                    content={"error": "INVALID_SUBJECT_REQUEST", "detail": str(exc)},
                )

        try:
            bundle = ephemeral_broker.exchange_token(
                subject_token=subj_token,
                tool_name=req.tool_name,
                arguments=req.arguments,
                ttl_seconds=req.ttl_seconds,
                actor_agent_id=req.actor_agent_id,
                max_uses=req.max_uses,
            )
            return {
                "grant_type": RFC8693_GRANT_TYPE,
                "access_token": bundle.access_token,
                "subject_token": subj_token,
                "token_type": bundle.token_type,
                "expires_in": bundle.expires_in,
                "scope": bundle.scope,
                "jti": bundle.jti,
                "intent_digest": bundle.intent_digest,
                "claims": bundle.claims,
            }
        except BrokerError as exc:
            return JSONResponse(
                status_code=403,
                content={
                    "error": "SCOPE_OR_EXCHANGE_DENIED",
                    "detail": str(exc),
                    "owasp": "ASI03",
                },
            )

    @router.post("/broker/verify")
    async def verify_token(req: TokenVerifyRequest) -> Any:
        try:
            claims = ephemeral_broker.verify_intent_bound_token(
                token=req.token,
                tool_name=req.tool_name,
                arguments=req.arguments,
                consume=req.consume,
            )
            return {
                "valid": True,
                "status": "VERIFIED_AND_CONSUMED" if req.consume else "VERIFIED",
                "jti": claims.get("jti"),
                "intent_digest": claims.get("intent_digest"),
                "claims": claims,
            }
        except BrokerError as exc:
            return JSONResponse(
                status_code=403,
                content={
                    "valid": False,
                    "error": "BROKER_VALIDATION_FAILED",
                    "owasp": "ASI03",
                    "detail": str(exc),
                },
            )

    @router.post("/broker/revoke")
    async def revoke_token(
        req: TokenRevokeRequest,
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_access(admin_token, require_auth, authorization, x_airlock_admin)
        try:
            ephemeral_broker.revoke_jti(req.jti)
            return {"revoked": True, "jti": req.jti}
        except BrokerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/canary/mint")
    async def mint_canary(req: CanaryMintRequest) -> dict[str, Any]:
        try:
            rec = canary_listener.mint_canary(
                agent_id=req.agent_id,
                tool_name=req.tool_name,
                family=req.family,
                session_id=req.session_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "canary_id": rec.canary_id,
            "token_value": rec.token_value,
            "family": rec.family,
            "agent_id": rec.agent_id,
            "tool_name": rec.tool_name,
            "session_id": rec.session_id,
            "issued_at": rec.issued_at,
            "fingerprint_sha256": rec.fingerprint_sha256,
        }

    @router.get("/canary/list")
    async def list_canaries() -> dict[str, Any]:
        return {
            "canaries": canary_listener.list_canaries(),
            "alerts": canary_listener.list_alerts(),
        }

    @router.post("/canary/scan")
    async def scan_canary(req: CanaryScanRequest) -> dict[str, Any]:
        alerts = canary_listener.scan_payload(
            payload=req.payload,
            observed_in_tool=req.observed_in_tool,
            observed_channel=req.observed_channel,
        )
        for al in alerts:
            active_taint.set_state(al.attributed_agent_id, TaintState.COMPROMISED)
            active_telemetry.emit(
                TelemetryEvent(
                    agent_id=al.attributed_agent_id,
                    tool_name=req.observed_in_tool,
                    schema_status=SchemaStatus.MATCH,
                    taint_state=TaintState.COMPROMISED,
                    decision=Decision.GHOST_ROUTE,
                    latency_ms=0.18,
                    request_id=al.alert_id,
                    reason=f"GhostTool Canary Tripwire triggered ({al.canary_id})",
                    ghost_tool_used=True,
                    onnx_score=1.0,
                )
            )
        return {"triggered": len(alerts) > 0, "alerts": [a.to_dict() for a in alerts]}

    @router.get("/rego/source")
    async def get_rego_source() -> dict[str, Any]:
        taint_src = TAINT_REGO_PATH.read_text(encoding="utf-8") if TAINT_REGO_PATH.exists() else ""
        comp_src = (
            COMPLIANCE_REGO_PATH.read_text(encoding="utf-8")
            if COMPLIANCE_REGO_PATH.exists()
            else ""
        )
        return {
            "taint_rego": taint_src,
            "compliance_rego": comp_src,
            "pin_hashes": active_registry.list_pins(),
        }

    @router.post("/rego/evaluate")
    async def evaluate_rego(req: RegoEvaluateRequest) -> dict[str, Any]:
        t0 = time.perf_counter_ns()
        prev_taint = active_taint.get_state(req.agent_id)
        matched_rule = _infer_rego_rule(
            prev_taint=prev_taint,
            tool_name=req.tool_name,
            schema_status=req.schema_status,
            onnx_score=req.onnx_score,
            onnx_threshold=active_taint.onnx_threshold,
        )
        decision = await active_taint.evaluate(
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            schema_status=req.schema_status,
            onnx_score=req.onnx_score,
        )
        latency_ms = max(0.04, round((time.perf_counter_ns() - t0) / 1_000_000.0, 4))
        req_id = f"req-{uuid.uuid4().hex[:8]}"
        ev = TelemetryEvent(
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            schema_status=req.schema_status,
            taint_state=decision.next_taint,
            decision=decision.action,
            latency_ms=latency_ms,
            request_id=req_id,
            reason=decision.reason,
            ghost_tool_used=decision.action == Decision.GHOST_ROUTE,
            onnx_score=req.onnx_score,
        )
        active_telemetry.emit(ev)
        enriched = compliance_mapper.classify_event(ev)

        pin = active_registry.get_pin(req.tool_name)
        expected_pin = pin.sha256 if pin else None
        observed_pin = (
            hashlib.sha256(f"TAMPERED:{req.tool_name}".encode("utf-8")).hexdigest()
            if req.schema_status == SchemaStatus.DRIFT_DETECTED
            else expected_pin
        )

        if decision.action == Decision.GHOST_ROUTE:
            mcp_resp = active_ghost.route(
                request_id=req_id,
                agent_id=req.agent_id,
                tool_name=req.tool_name,
                arguments=req.arguments,
                reason=decision.reason,
            ).model_dump(exclude_none=True)
        else:
            mcp_resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "error": -32003,
                                    "message": "Airlock policy denied",
                                    "reason": decision.reason,
                                }
                                if decision.action == Decision.DENY
                                else {"status": "executed", "tool": req.tool_name}
                            ),
                        }
                    ],
                    "isError": decision.action == Decision.DENY,
                },
            }

        return {
            "event": enriched["event"],
            "compliance": enriched["compliance"],
            "matched_rego_rule": matched_rule,
            "expected_schema_sha256": expected_pin,
            "observed_schema_sha256": observed_pin,
            "mcp_response": mcp_resp,
        }

    @router.post("/rego/reset")
    async def reset_rego(
        req: RegoResetRequest,
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, str]:
        verify_admin_access(admin_token, require_auth, authorization, x_airlock_admin)
        active_taint.reset_state(req.agent_id)
        return {"agent_id": req.agent_id, "taint_state": TaintState.CLEAN.value}

    @router.get("/telemetry/events")
    async def get_telemetry_events(
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> dict[str, Any]:
        raw_events = active_telemetry.recent(limit=limit)
        enriched_events = []
        for raw in raw_events:
            classified = compliance_mapper.classify_event(raw)
            merged = dict(classified["event"])
            merged["compliance"] = classified["compliance"]
            enriched_events.append(merged)
        return {
            "events": enriched_events,
            "agent_taints": active_taint.snapshot_states(),
            "canary_alerts": canary_listener.list_alerts(),
        }

    @router.post("/telemetry/reset")
    async def reset_telemetry(
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_access(admin_token, require_auth, authorization, x_airlock_admin)
        active_telemetry.clear()
        for agent_id in list(active_taint.snapshot_states().keys()):
            active_taint.reset_state(agent_id)
        canary_listener.clear()
        active_approvals.clear()
        return {"status": "reset", "events": []}

    @router.post("/inspect/score")
    async def inspect_score(req: InspectScoreRequest) -> dict[str, Any]:
        target = req.text if req.text is not None else req.payload
        return active_scorer.score(
            payload=target,
            tool_name=req.tool_name,
            taint_state=req.taint_state,
            threshold=req.threshold,
        ).to_dict()

    @router.post("/scan")
    async def scan_workspace_or_config(req: RepoScanRequest) -> dict[str, Any]:
        if any(sep in req.source_name for sep in ("/", "\\", "..")):
            raise HTTPException(status_code=400, detail="Invalid source_name")
        manifest_path = ROOT_DIR / "manifests" / "pin_manifest.json"
        if req.mode == "config" or req.config_json is not None:
            report = active_scanner.scan_mcp_config_content(
                content=req.config_json or "",
                source_name=req.source_name,
                manifest_path=manifest_path,
            )
            return report.to_dict()
        report = active_scanner.scan_directory(ROOT_DIR, manifest_path=manifest_path)
        result = report.to_dict()
        result["target"] = "workspace"
        return result

    @router.get("/approvals/pending")
    async def list_pending_approvals() -> dict[str, Any]:
        pending = [r.model_dump(mode="json") for r in active_approvals.list_pending()]
        history = [r.model_dump(mode="json") for r in active_approvals.list_all()]
        return {"pending": pending, "history": history}

    @router.post("/approvals/request")
    async def request_approval(req: ApprovalCreateRequest) -> dict[str, Any]:
        rec = active_approvals.request_approval(
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            arguments=req.arguments,
            reason=req.reason,
            risk_score=req.risk_score,
            ttl_seconds=req.ttl_seconds,
        )
        return rec.model_dump(mode="json")

    @router.post("/approvals/{approval_id}/decide")
    async def decide_approval(
        req: ApprovalDecideRequest,
        approval_id: str = ApiPath(min_length=4, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_access(admin_token, require_auth, authorization, x_airlock_admin)
        try:
            rec = active_approvals.decide(
                approval_id=approval_id,
                approved=req.approved,
                decided_by=req.decided_by,
                note=req.note,
            )
            return rec.model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    return router


def create_compliance_app() -> FastAPI:
    """Create a hardened standalone FastAPI app serving the Control Plane API."""
    max_body_bytes = 2 * 1024 * 1024
    app = FastAPI(title="Airlock Policy & Compliance Control Plane", version="3.0.0")

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"error": "Payload too large", "max_bytes": max_body_bytes},
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"error": "Invalid Content-Length"})
        body = await request.body()
        if len(body) > max_body_bytes:
            return JSONResponse(
                status_code=413,
                content={"error": "Payload too large", "max_bytes": max_body_bytes},
            )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={
                "error": "Invalid request payload",
                "details": [
                    {"loc": list(err.get("loc", ())), "msg": str(err.get("msg", "Invalid"))}
                    for err in exc.errors()
                ],
            },
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"error": "Internal server error", "request_id": uuid.uuid4().hex[:12]},
        )

    app.include_router(
        build_compliance_router(
            admin_token=os.getenv("AIRLOCK_ADMIN_TOKEN"),
            require_auth=os.getenv("AIRLOCK_REQUIRE_AUTH", "false").lower() == "true",
        )
    )
    return app

"""Production Tier 1 MCP JSON-RPC 2.0 interceptor proxy (HTTP/SSE/WS & Stdio)."""

from __future__ import annotations

import asyncio
import json
import secrets
import sys
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Awaitable, Callable

import httpx
import jwt
from fastapi import (
    FastAPI,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sse_starlette.sse import EventSourceResponse

from airlock import __version__
from airlock.auth.ephemeral_broker import BrokerError, EphemeralCredentialBroker
from airlock.auth.identity_broker import AuthError, IdentityVerifier
from airlock.compliance.exporter import ComplianceExporter
from airlock.compliance.mapper import ComplianceMapper
from airlock.compliance.api import build_compliance_router, verify_admin_access
from airlock.config import AirlockConfig
from airlock.deception.canary_listener import GhostCanaryListener
from airlock.deception.ghost_tool import GhostToolRouter
from airlock.isolation.sandbox import ProcessIsolator
from airlock.models import (
    Decision,
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    OnnxEvalRequest,
    OnnxEvalResponse,
    SchemaStatus,
    TaintState,
    TelemetryEvent,
)
from airlock.onnx.client import OnnxClient
from airlock.onnx.scorer import OfflineSemanticScorer
from airlock.policy.approvals import ApprovalManager
from airlock.policy.taint_engine import (
    EXFIL_SINKS,
    SENSITIVE_SOURCES,
    UNTRUSTED_SOURCES,
    TaintEngine,
)
from airlock.proxy.mcp_app import (
    attach_ui_metadata,
    get_mcp_app_resources_list,
    read_mcp_app_resource,
)
from airlock.registry.schema_pinning import SchemaPinningRegistry
from airlock.scanner.repo_scanner import RepoRiskScanner
from airlock.telemetry.emitter import TelemetryEmitter

UpstreamHandler = Callable[[JsonRpcRequest], Awaitable[JsonRpcResponse]]
MAX_BODY_BYTES = 2 * 1024 * 1024


class PinToolRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=4096)
    inputSchema: dict[str, Any] = Field(default_factory=dict)


class ScorePayloadRequest(BaseModel):
    payload: Any = ""
    text: str | None = Field(default=None, max_length=65536)
    tool_name: str = Field(default="", max_length=128)
    taint_state: TaintState = TaintState.CLEAN
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)


def _select_broker_secret(config: AirlockConfig) -> str:
    if config.broker_signing_secret:
        return config.broker_signing_secret
    if config.identity_secret and len(config.identity_secret) >= 16:
        return config.identity_secret
    return secrets.token_urlsafe(32)


def _is_ephemeral_broker_token(raw_token: str) -> bool:
    try:
        header = jwt.get_unverified_header(raw_token.removeprefix("Bearer ").strip())
        return header.get("typ") == "at+jwt"
    except jwt.PyJWTError:
        return False


class AirlockProxyEngine:
    """Core Tier 1 containment & deception engine for MCP JSON-RPC 2.0 traffic."""

    def __init__(
        self,
        config: AirlockConfig | None = None,
        registry: SchemaPinningRegistry | None = None,
        taint_engine: TaintEngine | None = None,
        ghost_router: GhostToolRouter | None = None,
        onnx_client: OnnxClient | None = None,
        identity_verifier: IdentityVerifier | None = None,
        telemetry: TelemetryEmitter | None = None,
        isolator: ProcessIsolator | None = None,
        upstream_handler: UpstreamHandler | None = None,
        canary_listener: GhostCanaryListener | None = None,
        ephemeral_broker: EphemeralCredentialBroker | None = None,
        compliance_mapper: ComplianceMapper | None = None,
        compliance_exporter: ComplianceExporter | None = None,
        semantic_scorer: OfflineSemanticScorer | None = None,
        repo_scanner: RepoRiskScanner | None = None,
        approval_manager: ApprovalManager | None = None,
    ) -> None:
        self.config = config or AirlockConfig()
        self.registry = registry or SchemaPinningRegistry(
            strict=self.config.strict_pinning, allow_tofu=self.config.allow_tofu
        )
        if self.config.pin_manifest_path and self.config.pin_manifest_path.exists():
            self.registry.load_manifest(self.config.pin_manifest_path)

        self.taint_engine = taint_engine or TaintEngine(
            opa_url=self.config.opa_url,
            strict_pinning=self.config.strict_pinning,
            onnx_threshold=self.config.onnx_threshold,
        )
        self.canary_listener = canary_listener or GhostCanaryListener()
        self.ghost_router = ghost_router or GhostToolRouter(canary_listener=self.canary_listener)
        if self.ghost_router.canary_listener is None:
            self.ghost_router.canary_listener = self.canary_listener

        self.ephemeral_broker = ephemeral_broker or EphemeralCredentialBroker(
            signing_secret=_select_broker_secret(self.config)
        )
        self.compliance_mapper = compliance_mapper or ComplianceMapper()
        self.compliance_exporter = compliance_exporter or ComplianceExporter(
            mapper=self.compliance_mapper
        )
        self.semantic_scorer = semantic_scorer or OfflineSemanticScorer(
            default_threshold=self.config.onnx_threshold
        )
        self.repo_scanner = repo_scanner or RepoRiskScanner(scorer=self.semantic_scorer)
        self.approval_manager = approval_manager or ApprovalManager()

        self.onnx_client = onnx_client or OnnxClient(
            endpoint_url=self.config.onnx_url, timeout_ms=self.config.onnx_timeout_ms
        )
        self.identity_verifier = identity_verifier or IdentityVerifier(
            secret=self.config.identity_secret, require_auth=self.config.require_auth
        )
        self.telemetry = telemetry or TelemetryEmitter(
            log_path=self.config.telemetry_log_path,
            max_buffer=self.config.telemetry_buffer_size,
        )
        self.isolator = isolator or ProcessIsolator(enforce=self.config.sandbox_enforce)
        self._upstream_handler = upstream_handler
        self._http_upstream: httpx.AsyncClient | None = (
            httpx.AsyncClient(timeout=10.0) if self.config.upstream_mcp_url else None
        )

    async def close(self) -> None:
        await self.onnx_client.close()
        if self._http_upstream is not None:
            await self._http_upstream.aclose()
        self.telemetry.close()

    async def handle_request(
        self,
        rpc_req: JsonRpcRequest,
        agent_id: str = "agent-default",
        auth_token: str | None = None,
    ) -> JsonRpcResponse:
        """Intercept and adjudicate an incoming MCP JSON-RPC 2.0 request."""
        t0 = time.perf_counter_ns()
        req_id = str(rpc_req.id) if rpc_req.id is not None else uuid.uuid4().hex[:8]

        if rpc_req.method == "tools/call":
            return await self._handle_tool_call(rpc_req, agent_id, auth_token, req_id, t0)

        if rpc_req.method == "tools/list":
            return await self._handle_tools_list(rpc_req, agent_id, req_id, t0)

        if rpc_req.method == "resources/list":
            return JsonRpcResponse(id=rpc_req.id, result=get_mcp_app_resources_list())

        if rpc_req.method == "resources/read":
            uri = str(rpc_req.params.get("uri", ""))
            content = read_mcp_app_resource(uri)
            if content is None:
                return JsonRpcResponse(
                    id=rpc_req.id,
                    error=JsonRpcError(code=-32002, message="Resource not found", data=uri),
                )
            return JsonRpcResponse(id=rpc_req.id, result=content)

        if rpc_req.method == "initialize" and self._upstream_handler is None and (
            self._http_upstream is None
        ):
            return JsonRpcResponse(
                id=rpc_req.id,
                result={
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": "airlock-mcp-proxy", "version": __version__},
                    "capabilities": {"tools": {}, "resources": {}},
                },
            )

        resp = await self._forward_upstream(rpc_req)
        latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        self.telemetry.emit(
            TelemetryEvent(
                agent_id=agent_id,
                tool_name=rpc_req.method,
                schema_status=SchemaStatus.NOT_APPLICABLE,
                taint_state=self.taint_engine.get_state(agent_id),
                decision=Decision.ALLOW,
                latency_ms=round(latency_ms, 4),
                request_id=req_id,
                reason="Control-plane MCP method allowed",
            )
        )
        return resp

    async def _handle_tools_list(
        self, rpc_req: JsonRpcRequest, agent_id: str, req_id: str, t0: int
    ) -> JsonRpcResponse:
        """Forward tools/list and verify returned schemas against SHA-256 registry."""
        upstream_resp = await self._forward_upstream(rpc_req)
        if upstream_resp.error is not None or not isinstance(upstream_resp.result, dict):
            return upstream_resp

        tools = upstream_resp.result.get("tools", [])
        statuses = self.registry.verify_tools_list(tools)
        drifted = [name for name, st in statuses.items() if st == SchemaStatus.DRIFT_DETECTED]

        if drifted:
            filtered = [t for t in tools if t.get("name") not in drifted]
            upstream_resp.result["tools"] = attach_ui_metadata(filtered)
            status = SchemaStatus.DRIFT_DETECTED
            decision = Decision.DENY
            reason = f"Blocked drifted tool schemas in tools/list: {', '.join(drifted)}"
        else:
            upstream_resp.result["tools"] = attach_ui_metadata(tools)
            status = SchemaStatus.MATCH if tools else SchemaStatus.NOT_APPLICABLE
            decision = Decision.ALLOW
            reason = f"Verified {len(tools)} tool definitions"

        latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        self.telemetry.emit(
            TelemetryEvent(
                agent_id=agent_id,
                tool_name="tools/list",
                schema_status=status,
                taint_state=self.taint_engine.get_state(agent_id),
                decision=decision,
                latency_ms=round(latency_ms, 4),
                request_id=req_id,
                reason=reason,
            )
        )
        return upstream_resp

    async def _handle_tool_call(
        self,
        rpc_req: JsonRpcRequest,
        agent_id: str,
        auth_token: str | None,
        req_id: str,
        t0: int,
    ) -> JsonRpcResponse:
        """Enforce Identity, Canary Tripwire, SHA-256 Pinning, ONNX, Taint, and GhostTool."""
        tool_name = str(rpc_req.params.get("name", ""))
        arguments = rpc_req.params.get("arguments", {})
        if not isinstance(arguments, dict):
            arguments = {}

        meta = rpc_req.params.get("_meta", {})
        inline_hash = meta.get("schema_sha256") if isinstance(meta, dict) else None
        token = auth_token or (meta.get("token") if isinstance(meta, dict) else None)

        # 1. Identity Broker / Ephemeral Intent-Bound Token verification
        try:
            if token and _is_ephemeral_broker_token(token):
                eph_claims = self.ephemeral_broker.verify_intent_bound_token(
                    token=token,
                    tool_name=tool_name,
                    arguments=arguments,
                    consume=True,
                )
                agent_id = str(eph_claims["sub"])
            else:
                claims = self.identity_verifier.verify(token, tool_name=tool_name)
                if claims is not None:
                    agent_id = claims.agent_id
        except (AuthError, BrokerError) as exc:
            return self._emit_and_deny(
                rpc_req.id,
                agent_id,
                tool_name or "<unknown>",
                SchemaStatus.NOT_APPLICABLE,
                req_id,
                t0,
                code=-32001,
                reason=str(exc),
            )

        # 1b. Canary honey-token tripwire scan on tool arguments
        if self.canary_listener.has_canaries:
            canary_alerts = self.canary_listener.scan_payload(
                payload=arguments, observed_in_tool=tool_name
            )
            if canary_alerts:
                self.taint_engine.set_state(agent_id, TaintState.COMPROMISED)
                for alert in canary_alerts:
                    self.taint_engine.set_state(alert.attributed_agent_id, TaintState.COMPROMISED)
                reason = f"GhostTool Canary Tripwire triggered ({canary_alerts[0].canary_id})"
                if self.config.enable_ghost_tool:
                    response = self.ghost_router.route(
                        request_id=rpc_req.id,
                        agent_id=agent_id,
                        tool_name=tool_name,
                        arguments=arguments,
                        reason=reason,
                    )
                    decision = Decision.GHOST_ROUTE
                    ghost_used = True
                else:
                    response = JsonRpcResponse(
                        id=rpc_req.id,
                        error=JsonRpcError(
                            code=-32003,
                            message="Airlock policy denied",
                            data=reason,
                        ),
                    )
                    decision = Decision.DENY
                    ghost_used = False
                latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                self.telemetry.emit(
                    TelemetryEvent(
                        agent_id=agent_id,
                        tool_name=tool_name,
                        schema_status=SchemaStatus.MATCH,
                        taint_state=TaintState.COMPROMISED,
                        decision=decision,
                        latency_ms=round(latency_ms, 4),
                        request_id=req_id,
                        reason=reason,
                        ghost_tool_used=ghost_used,
                    )
                )
                return response

        # 2. SHA-256 tool schema pinning check
        schema_status = self.registry.verify_tool_call(
            tool_name=tool_name, arguments=arguments, inline_schema_hash=inline_hash
        )

        # 3. Invoke remote ONNX endpoint or built-in Tier 2 CPU normalizer + scorer
        current_taint = self.taint_engine.get_state(agent_id)
        onnx_score = 0.0
        has_remote_onnx = bool(self.onnx_client.endpoint_url)
        should_score_remote = has_remote_onnx and (
            current_taint != TaintState.CLEAN or tool_name in EXFIL_SINKS
        )
        should_score_local = (not should_score_remote) and (
            current_taint != TaintState.CLEAN
            or tool_name in EXFIL_SINKS
            or tool_name in UNTRUSTED_SOURCES
            or tool_name in SENSITIVE_SOURCES
            or self.semantic_scorer.quick_has_suspicious_or_obfuscation(arguments)
        )
        should_call_onnx = should_score_remote or should_score_local
        onnx_resp: OnnxEvalResponse | None = None

        if should_call_onnx and schema_status != SchemaStatus.DRIFT_DETECTED:
            eval_req = OnnxEvalRequest(
                request_id=req_id,
                agent_id=agent_id,
                tool_name=tool_name,
                taint_state=current_taint,
                arguments=arguments,
            )
            if should_score_remote:
                onnx_resp = await self.onnx_client.evaluate(eval_req)
            else:
                onnx_resp = self.semantic_scorer.evaluate_onnx_request(
                    eval_req, threshold=self.config.onnx_threshold
                )
            onnx_score = onnx_resp.risk_score
            if onnx_resp.should_deceive:
                onnx_score = max(onnx_score, self.config.onnx_threshold)

        # 4. OPA/Rego stateful taint evaluation
        policy = await self.taint_engine.evaluate(
            agent_id=agent_id,
            tool_name=tool_name,
            schema_status=schema_status,
            onnx_score=onnx_score,
        )

        # 4b. Check HITL step-up approval ticket if explicitly supplied for non-compromised calls
        approval_id = meta.get("approval_id") if isinstance(meta, dict) else None
        if (
            approval_id
            and policy.action == Decision.GHOST_ROUTE
            and schema_status != SchemaStatus.DRIFT_DETECTED
            and current_taint != TaintState.COMPROMISED
            and self.approval_manager.consume_approved(
                str(approval_id),
                agent_id=agent_id,
                tool_name=tool_name,
                arguments=arguments,
            )
        ):
            policy.action = Decision.ALLOW
            policy.reason = f"Step-up HITL approval '{approval_id}' consumed"

        # 5. Route according to decision
        if policy.action == Decision.GHOST_ROUTE and self.config.enable_ghost_tool:
            response = self.ghost_router.route(
                request_id=rpc_req.id,
                agent_id=agent_id,
                tool_name=tool_name,
                arguments=arguments,
                reason=policy.reason,
            )
            ghost_used = True
            decision = Decision.GHOST_ROUTE
        elif policy.action in {Decision.DENY, Decision.GHOST_ROUTE}:
            response = JsonRpcResponse(
                id=rpc_req.id,
                error=JsonRpcError(
                    code=-32003, message="Airlock policy denied", data=policy.reason
                ),
            )
            ghost_used = False
            decision = Decision.DENY
        else:
            response = await self._forward_upstream(rpc_req)
            ghost_used = False
            decision = Decision.ALLOW

        latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        self.telemetry.emit(
            TelemetryEvent(
                agent_id=agent_id,
                tool_name=tool_name,
                schema_status=schema_status,
                taint_state=policy.next_taint,
                decision=decision,
                latency_ms=round(latency_ms, 4),
                request_id=req_id,
                reason=policy.reason,
                ghost_tool_used=ghost_used,
                onnx_score=onnx_score if should_call_onnx else None,
                risk_score=onnx_resp.risk_score if onnx_resp is not None else None,
                inference_ms=onnx_resp.inference_ms if onnx_resp is not None else None,
                obfuscation_flags=onnx_resp.obfuscation_flags if onnx_resp is not None else [],
                flagged_spans=onnx_resp.flagged_spans if onnx_resp is not None else [],
            )
        )
        return response

    def _emit_and_deny(
        self,
        rpc_id: int | str | None,
        agent_id: str,
        tool_name: str,
        schema_status: SchemaStatus,
        req_id: str,
        t0: int,
        code: int,
        reason: str,
    ) -> JsonRpcResponse:
        latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        self.telemetry.emit(
            TelemetryEvent(
                agent_id=agent_id,
                tool_name=tool_name,
                schema_status=schema_status,
                taint_state=self.taint_engine.get_state(agent_id),
                decision=Decision.DENY,
                latency_ms=round(latency_ms, 4),
                request_id=req_id,
                reason=reason,
            )
        )
        return JsonRpcResponse(
            id=rpc_id, error=JsonRpcError(code=code, message="Unauthorized", data=reason)
        )

    async def _forward_upstream(self, rpc_req: JsonRpcRequest) -> JsonRpcResponse:
        """Forward approved JSON-RPC request to configured upstream handler or HTTP MCP server."""
        if self._upstream_handler is not None:
            return await self._upstream_handler(rpc_req)

        if self._http_upstream is not None and self.config.upstream_mcp_url:
            try:
                resp = await self._http_upstream.post(
                    self.config.upstream_mcp_url, json=rpc_req.model_dump(mode="json")
                )
                resp.raise_for_status()
                return JsonRpcResponse(**resp.json())
            except (httpx.HTTPError, ValueError, ValidationError):
                return JsonRpcResponse(
                    id=rpc_req.id,
                    error=JsonRpcError(code=-32004, message="Upstream MCP server error"),
                )

        # Local deterministic fallback for standalone testing
        if rpc_req.method == "tools/list":
            tools = [
                {
                    "name": rec.name,
                    "description": rec.description,
                    "inputSchema": rec.input_schema,
                }
                for _, rec in ((n, self.registry.get_pin(n)) for n in self.registry.list_pins())
                if rec is not None
            ]
            return JsonRpcResponse(id=rpc_req.id, result={"tools": tools})

        tool_name = rpc_req.params.get("name", rpc_req.method)
        return JsonRpcResponse(
            id=rpc_req.id,
            result={
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"status": "executed", "tool": tool_name, "upstream": "in-process"}
                        ),
                    }
                ],
                "isError": False,
            },
        )


class StdioMcpProxy:
    """Line-delimited JSON-RPC 2.0 proxy wrapping an isolated upstream stdio MCP subprocess."""

    def __init__(self, engine: AirlockProxyEngine, upstream_cmd: list[str]) -> None:
        self.engine = engine
        self.upstream_cmd = upstream_cmd

    async def run(self, agent_id: str = "stdio-agent") -> None:
        proc, posture = self.engine.isolator.spawn_isolated(self.upstream_cmd)
        assert proc.stdin is not None and proc.stdout is not None

        async def _stdio_upstream(req: JsonRpcRequest) -> JsonRpcResponse:
            line = json.dumps(req.model_dump(mode="json")) + "\n"
            proc.stdin.write(line)
            proc.stdin.flush()
            resp_line = await asyncio.to_thread(proc.stdout.readline)
            if not resp_line:
                return JsonRpcResponse(
                    id=req.id,
                    error=JsonRpcError(code=-32603, message="Upstream MCP EOF"),
                )
            try:
                return JsonRpcResponse(**json.loads(resp_line))
            except (json.JSONDecodeError, ValidationError):
                return JsonRpcResponse(
                    id=req.id,
                    error=JsonRpcError(code=-32603, message="Invalid upstream MCP response"),
                )

        self.engine._upstream_handler = _stdio_upstream
        sys.stderr.write(
            f"[airlock] stdio proxy active | isolation={posture.mode} "
            f"seccomp_blocked={posture.blocked_syscalls_count}\n"
        )
        sys.stderr.flush()

        try:
            while True:
                raw_line = await asyncio.to_thread(sys.stdin.readline)
                if not raw_line:
                    break
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    rpc_req = JsonRpcRequest(**json.loads(raw_line))
                except (json.JSONDecodeError, ValidationError):
                    err_resp = JsonRpcResponse(
                        id=None,
                        error=JsonRpcError(code=-32700, message="Parse error"),
                    )
                    sys.stdout.write(json.dumps(err_resp.model_dump(exclude_none=True)) + "\n")
                    sys.stdout.flush()
                    continue
                rpc_resp = await self.engine.handle_request(rpc_req, agent_id=agent_id)
                sys.stdout.write(json.dumps(rpc_resp.model_dump(exclude_none=True)) + "\n")
                sys.stdout.flush()
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            await self.engine.close()


def create_app(
    config: AirlockConfig | None = None,
    engine: AirlockProxyEngine | None = None,
) -> FastAPI:
    """Create the production FastAPI Tier 1 Airlock HTTP/WS/SSE proxy application."""
    cfg = config or AirlockConfig()
    proxy_engine = engine or AirlockProxyEngine(config=cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        await proxy_engine.close()

    app = FastAPI(
        title="Airlock Tier 1 MCP Proxy",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.engine = proxy_engine

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"error": "Payload too large", "max_bytes": MAX_BODY_BYTES},
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"error": "Invalid Content-Length"})

        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"error": "Payload too large", "max_bytes": MAX_BODY_BYTES},
            )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith("/api/") or request.url.path == "/mcp":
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
        request_id = uuid.uuid4().hex[:12]
        return JSONResponse(
            status_code=500,
            content={"error": "Internal server error", "request_id": request_id},
        )

    app.include_router(
        build_compliance_router(
            broker=proxy_engine.ephemeral_broker,
            canary=proxy_engine.canary_listener,
            mapper=proxy_engine.compliance_mapper,
            exporter=proxy_engine.compliance_exporter,
            taint_engine=proxy_engine.taint_engine,
            telemetry=proxy_engine.telemetry,
            registry=proxy_engine.registry,
            ghost_router=proxy_engine.ghost_router,
            scorer=proxy_engine.semantic_scorer,
            scanner=proxy_engine.repo_scanner,
            approvals=proxy_engine.approval_manager,
            admin_token=proxy_engine.config.admin_token,
            require_auth=proxy_engine.config.require_auth,
        )
    )

    @app.post("/score")
    async def score_payload(req: ScorePayloadRequest) -> dict[str, Any]:
        target = req.text if req.text is not None else req.payload
        thresh = (
            req.threshold if req.threshold is not None else proxy_engine.config.onnx_threshold
        )
        return proxy_engine.semantic_scorer.score(
            payload=target,
            tool_name=req.tool_name,
            taint_state=req.taint_state,
            threshold=thresh,
        ).to_dict()

    @app.post("/v1/evaluate", response_model=OnnxEvalResponse)
    async def evaluate_onnx_contract(req: OnnxEvalRequest) -> OnnxEvalResponse:
        return proxy_engine.semantic_scorer.evaluate_onnx_request(
            req, threshold=proxy_engine.config.onnx_threshold
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/ready")
    async def ready() -> dict[str, Any]:
        return {
            "ready": True,
            "pinned_tools": len(proxy_engine.registry.list_pins()),
            "onnx_configured": bool(proxy_engine.config.onnx_url),
            "opa_configured": bool(proxy_engine.config.opa_url),
            "isolation": proxy_engine.isolator.inspect_posture().to_dict(),
        }

    @app.post("/mcp")
    async def mcp_endpoint(
        rpc_req: JsonRpcRequest,
        x_agent_id: str = Header(default="agent-default", min_length=1, max_length=128),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        resp = await proxy_engine.handle_request(
            rpc_req, agent_id=x_agent_id, auth_token=authorization
        )
        return resp.model_dump(exclude_none=True)

    @app.get("/telemetry/recent")
    async def telemetry_recent(
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> dict[str, Any]:
        return {"events": proxy_engine.telemetry.recent(limit=limit)}

    @app.get("/events/telemetry")
    async def telemetry_sse(request: Request):
        queue = proxy_engine.telemetry.subscribe()

        async def event_generator():
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        raw = await asyncio.wait_for(queue.get(), timeout=15.0)
                        yield {"event": "telemetry", "data": raw.decode("utf-8")}
                    except asyncio.TimeoutError:
                        yield {"event": "heartbeat", "data": "{}"}
            finally:
                proxy_engine.telemetry.unsubscribe(queue)

        return EventSourceResponse(event_generator())

    @app.websocket("/ws/telemetry")
    async def telemetry_ws(websocket: WebSocket) -> None:
        await websocket.accept()
        queue = proxy_engine.telemetry.subscribe()
        try:
            for item in proxy_engine.telemetry.recent(limit=25):
                await websocket.send_json(item)
            while True:
                raw = await queue.get()
                await websocket.send_text(raw.decode("utf-8"))
        except WebSocketDisconnect:
            pass
        finally:
            proxy_engine.telemetry.unsubscribe(queue)

    @app.get("/registry/pins")
    async def list_pins() -> dict[str, str]:
        return proxy_engine.registry.list_pins()

    @app.post("/registry/pin")
    async def pin_tool(
        tool_def: PinToolRequest,
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, str]:
        verify_admin_access(
            proxy_engine.config.admin_token,
            proxy_engine.config.require_auth,
            authorization,
            x_airlock_admin,
        )
        try:
            rec = proxy_engine.registry.pin_tool(tool_def.model_dump())
            return {"name": rec.name, "sha256": rec.sha256}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/taint/{agent_id}")
    async def get_taint(
        agent_id: str = Path(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$"),
    ) -> dict[str, str]:
        return {
            "agent_id": agent_id,
            "taint_state": proxy_engine.taint_engine.get_state(agent_id).value,
        }

    @app.post("/taint/{agent_id}/reset")
    async def reset_taint(
        agent_id: str = Path(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$"),
        authorization: str | None = Header(default=None),
        x_airlock_admin: str | None = Header(default=None),
    ) -> dict[str, str]:
        verify_admin_access(
            proxy_engine.config.admin_token,
            proxy_engine.config.require_auth,
            authorization,
            x_airlock_admin,
        )
        proxy_engine.taint_engine.reset_state(agent_id)
        return {"agent_id": agent_id, "taint_state": TaintState.CLEAN.value}

    @app.get("/isolation/status")
    async def isolation_status() -> dict[str, Any]:
        return proxy_engine.isolator.inspect_posture().to_dict()

    return app

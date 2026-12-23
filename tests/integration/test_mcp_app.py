"""Integration tests for SEP-1865 MCP App resources and metadata in AirlockProxyEngine."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from airlock.config import AirlockConfig
from airlock.proxy.mcp_app import MCP_APP_MIME, MCP_APP_URI
from airlock.proxy.tier1_proxy import create_app

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "manifests" / "pin_manifest.json"


def test_mcp_app_initialize_resources_and_tools_metadata(tmp_path: Path) -> None:
    cfg = AirlockConfig(
        pin_manifest_path=MANIFEST,
        telemetry_log_path=tmp_path / "telemetry.jsonl",
        require_auth=False,
        strict_pinning=True,
    )
    client = TestClient(create_app(config=cfg))

    # 1. initialize advertises capabilities.resources
    init_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    )
    assert init_resp.status_code == 200
    init_res = init_resp.json()["result"]
    assert "resources" in init_res["capabilities"]
    assert "tools" in init_res["capabilities"]

    # 2. resources/list exposes ui://airlock/console.html with strict CSP metadata
    list_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}},
    )
    assert list_resp.status_code == 200
    resources = list_resp.json()["result"]["resources"]
    assert len(resources) == 1
    app_res = resources[0]
    assert app_res["uri"] == MCP_APP_URI
    assert app_res["mimeType"] == MCP_APP_MIME
    csp = app_res["_meta"]["ui"]["csp"]
    assert csp["connectDomains"] == []
    assert csp["resourceDomains"] == []
    assert csp["frameDomains"] == []

    # 3. resources/read returns self-contained HTML with SEP-1865 bridge & zero external URLs
    read_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": {"uri": MCP_APP_URI},
        },
    )
    assert read_resp.status_code == 200
    contents = read_resp.json()["result"]["contents"]
    assert len(contents) == 1
    html = contents[0]["text"]
    assert contents[0]["mimeType"] == MCP_APP_MIME
    assert "ui/notifications/tool-result" in html
    assert "ui/notifications/host-context-changed" in html
    assert "--color-background-primary" in html
    assert "https://" not in html
    assert "http://" not in html

    # 4. Unknown resource URI returns JSON-RPC -32002
    missing_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "ui://airlock/nonexistent.html"},
        },
    )
    assert missing_resp.status_code == 200
    assert missing_resp.json()["error"]["code"] == -32002

    # 5. tools/list attaches _meta.ui.resourceUri
    tools_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
    )
    assert tools_resp.status_code == 200
    tools = tools_resp.json()["result"]["tools"]
    assert len(tools) >= 1
    for tool in tools:
        assert tool["_meta"]["ui"]["resourceUri"] == MCP_APP_URI

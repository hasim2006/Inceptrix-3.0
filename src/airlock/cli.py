"""CLI & Backstage Console System Monitor (Stage Role) for Airlock."""

from __future__ import annotations

import asyncio
import json
import statistics
import time
from pathlib import Path
from typing import Optional
import httpx
import typer
import uvicorn
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from airlock.config import AirlockConfig
from airlock.isolation.sandbox import ProcessIsolator
from airlock.models import JsonRpcRequest
from airlock.proxy.tier1_proxy import AirlockProxyEngine, StdioMcpProxy, create_app
from airlock.registry.schema_pinning import SchemaPinningRegistry

app = typer.Typer(
    name="airlock",
    help="INCEPTRIX 3.0: Airlock — Zero-Trust Runtime Containment & Active Deception Plane",
    add_completion=False,
)
console = Console()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8080, help="HTTP/WS/SSE port"),
    manifest: Optional[Path] = typer.Option(
        Path("examples/pin_manifest.json"), help="SHA-256 tool pin manifest"
    ),
    onnx_url: Optional[str] = typer.Option(None, help="Prabhav's local ONNX endpoint URL"),
    opa_url: Optional[str] = typer.Option(None, help="External OPA REST endpoint URL"),
    strict_pinning: bool = typer.Option(True, help="Reject unpinned tools"),
) -> None:
    """Start the production Tier 1 Airlock MCP JSON-RPC HTTP/WS/SSE proxy."""
    cfg = AirlockConfig(
        host=host,
        port=port,
        pin_manifest_path=manifest if manifest and manifest.exists() else None,
        onnx_url=onnx_url,
        opa_url=opa_url,
        strict_pinning=strict_pinning,
    )
    fastapi_app = create_app(config=cfg)
    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")


@app.command("proxy-stdio")
def proxy_stdio(
    upstream_cmd: list[str] = typer.Argument(..., help="Upstream MCP server command"),
    manifest: Optional[Path] = typer.Option(
        Path("examples/pin_manifest.json"), help="SHA-256 tool pin manifest"
    ),
    agent_id: str = typer.Option("stdio-agent", help="Agent identifier"),
) -> None:
    """Run Tier 1 stdio JSON-RPC proxy wrapping an isolated upstream MCP process."""
    cfg = AirlockConfig(
        pin_manifest_path=manifest if manifest and manifest.exists() else None
    )
    engine = AirlockProxyEngine(config=cfg)
    proxy = StdioMcpProxy(engine=engine, upstream_cmd=upstream_cmd)
    asyncio.run(proxy.run(agent_id=agent_id))


@app.command()
def pin(
    manifest: Path = typer.Option(Path("examples/pin_manifest.json"), help="Manifest JSON path"),
) -> None:
    """Compute and display canonical SHA-256 hashes for all tools in a pin manifest."""
    reg = SchemaPinningRegistry()
    count = reg.load_manifest(manifest)
    table = Table(title=f"Airlock SHA-256 Pinning Registry ({count} tools)")
    table.add_column("Tool Name", style="cyan", no_wrap=True)
    table.add_column("Canonical SHA-256 Digest", style="green")
    for name, digest in reg.list_pins().items():
        table.add_row(name, digest)
    console.print(table)

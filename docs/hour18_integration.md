# Hour 18 System Integration Runbook (Hasim)

## Service Ports & Endpoints (Default Local Integration)

| Service | Owner | Default Endpoint | Health Endpoint |
| --- | --- | --- | --- |
| Tier 1 Airlock Proxy | Hasim | `http://127.0.0.1:8080/mcp` | `GET /healthz`, `GET /ready` |
| Telemetry Stream (WS / SSE) | Hasim → Arnab | `ws://127.0.0.1:8080/ws/telemetry` & `/events/telemetry` | `GET /telemetry/recent` |
| Local ONNX Inference | Prabhav | `http://127.0.0.1:9001/v1/evaluate` (gRPC `:9002`) | `GET /healthz` |
| Identity Broker | Auth Team | `http://127.0.0.1:9003/v1/introspect` | `GET /healthz` |
| OPA Policy Engine (Optional) | Hasim | `http://127.0.0.1:8181/v1/data/airlock/taint/decision` | `GET /health` |

## Integration Checklist at Hour 18

1. **Pinning Handshake**: Generate canonical SHA-256 pin manifest from approved MCP servers:
   `python -m airlock pin --manifest manifests/pin_manifest.json`
2. **ONNX Connectivity**: Verify `AIRLOCK_ONNX_URL` responds within `<15 ms` p95 on `POST /v1/evaluate` using `contracts/onnx/onnx_eval.schema.json` or `contracts/onnx/airlock_onnx.proto`.
3. **Dashboard Stream**: Point Arnab's React/Next.js dashboard WebSocket client to `ws://127.0.0.1:8080/ws/telemetry` (or SSE `/events/telemetry`). Verify the 7 mandatory keys:
   `timestamp`, `agent_id`, `tool_name`, `schema_status`, `taint_state`, `decision`, `latency_ms`.
4. **Stage Demo Console**: Run `python -m airlock monitor --url http://127.0.0.1:8080` in a full-screen terminal backstage to show live kernel/proxy telemetry, p50/p99 latency, and GhostTool hits.

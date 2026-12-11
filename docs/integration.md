# Service Integration Reference

## Default Local Service Endpoints

| Service | Default Endpoint | Health Endpoint |
| --- | --- | --- |
| Tier 1 Airlock Proxy | `http://127.0.0.1:8080/mcp` | `GET /healthz`, `GET /ready` |
| Telemetry Stream (WS / SSE) | `ws://127.0.0.1:8080/ws/telemetry` & `/events/telemetry` | `GET /telemetry/recent` |
| Local ONNX Inference | `http://127.0.0.1:9001/v1/evaluate` (gRPC `:9002`) | `GET /healthz` |
| Identity Broker | `http://127.0.0.1:9003/v1/introspect` | `GET /healthz` |
| OPA Policy Engine (Optional) | `http://127.0.0.1:8181/v1/data/airlock/taint/decision` | `GET /health` |

## Integration Checklist

1. **Pinning Handshake**: Generate canonical SHA-256 pin manifest from approved MCP servers:
   `python -m airlock pin --manifest manifests/pin_manifest.json`
2. **ONNX Connectivity**: Verify `AIRLOCK_ONNX_URL` responds within `<15 ms` p95 on `POST /v1/evaluate` using `contracts/onnx/onnx_eval.schema.json` or `contracts/onnx/airlock_onnx.proto`.
3. **Dashboard Stream**: Point the telemetry dashboard WebSocket client to `ws://127.0.0.1:8080/ws/telemetry` (or SSE `/events/telemetry`). Verify the 7 mandatory keys:
   `timestamp`, `agent_id`, `tool_name`, `schema_status`, `taint_state`, `decision`, `latency_ms`.
4. **Live Console Monitor**: Run `python -m airlock monitor --url http://127.0.0.1:8080` to inspect live proxy telemetry, p50/p99 latency, and GhostTool events.

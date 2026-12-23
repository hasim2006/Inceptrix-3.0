# AIRLOCK

Zero-Trust Runtime Containment, Active Deception, and Compliance Plane for Autonomous AI Agents.

## Components

- **Tier 1 MCP Proxy** (`src/airlock/proxy/tier1_proxy.py`): JSON-RPC 2.0 interceptor (`stdio` and HTTP/SSE/WebSocket) with sub-millisecond fast-path evaluation and integrated Control Plane API.
- **SHA-256 Schema Pinning** (`src/airlock/registry/schema_pinning.py`): Canonical tool schema fingerprinting to detect MCP rug-pulls, shadow redefinitions, and parameter drift.
- **Stateful Taint Engine** (`src/airlock/policy/taint_engine.py`): Cross-turn information-flow tracking (`CLEAN` -> `TAINTED_INPUT` / `SENSITIVE_READ` -> `HIGH_RISK` / `COMPROMISED`) backed by `policies/airlock_taint.rego`, `policies/airlock_compliance.rego`, and optional OPA sidecar.
- **RFC 9068/8693 Ephemeral Broker** (`src/airlock/auth/ephemeral_broker.py`): Short-lived, single-use, intent-bound JWT capability tokens (`intent_digest` + `jti` anti-replay + `act` delegation).
- **GhostTool Deception & Canary Tripwire** (`src/airlock/deception/`): Routes drifted or exfiltration-bound calls to synthetic decoy payloads (`GHOST_ROUTE`) and tracks watermarked canary honey-tokens (`GhostCanaryListener`) across outbound tool arguments.
- **Regulatory Compliance & Signed Exports** (`src/airlock/compliance/`): Maps telemetry to OWASP Agentic Top 10 (`ASI01`–`ASI10`), SOC 2, ISO 27001, India DPDP Rules 2025, and CERT-In 6-hour packets with SHA-256 hash-chained **Ed25519** signatures.
- **Tier 2 De-Obfuscation & Offline Scorer** (`src/airlock/onnx/normalizer.py`, `src/airlock/onnx/scorer.py`): Strips zero-width characters, folds Unicode homoglyphs, iteratively decodes bounded Base64/Hex/URL payloads, and scores injection/exfiltration spans in <10 ms on CPU.
- **60-Second Repo Risk Scanner** (`src/airlock/scanner/repo_scanner.py`): Scans workspaces and MCP configs for plaintext credentials, unpinned runners (`npx -y`, `uvx`, `sh -c`), missing schema pins, and poisoned descriptions (`0–100` Risk Score).
- **HITL Step-Up Approvals & SEP-1865 MCP App** (`src/airlock/policy/approvals.py`, `src/airlock/proxy/mcp_app.py`): Operator approval queue for high-risk actions plus `ui://airlock/console.html` (`text/html;profile=mcp-app`) via `resources/list` and `resources/read`.
- **Process Isolation** (`src/airlock/isolation/sandbox.py`): Linux eBPF LSM (`isolation/ebpf/airlock_lsm.bpf.c`), seccomp profile (`isolation/seccomp/seccomp_profile.json`), `NO_NEW_PRIVS`, and RLIMIT containment.
- **Web Workbench & Telemetry** (`web/`): Hardened localhost UI (`http://127.0.0.1:4173`) backed by the FastAPI proxy (`http://127.0.0.1:8080`), plus live `/ws/telemetry`, `/events/telemetry`, `/telemetry/recent`, and `/api/*` endpoints.

## Quick Start

```bash
python -m pip install --no-build-isolation --no-deps -e .
python -m pytest -v
python -m airlock serve --host 127.0.0.1 --port 8080
python -m airlock scan .
python -m airlock eval
python -m airlock wrap -- python examples/mcp/mock_mcp_server.py
python -m airlock monitor --url http://127.0.0.1:8080
python -m airlock benchmark --iterations 500
```

## Control Plane & Proxy Endpoints (`:8080`)

- `GET /healthz`, `GET /ready`, `GET /isolation/status`
- `POST /mcp` (`tools/list`, `tools/call`, `resources/list`, `resources/read`), `GET /registry/pins`, `POST /registry/pin`, `GET /taint/{agent_id}`, `POST /taint/{agent_id}/reset`
- `POST /score`, `POST /v1/evaluate`, `POST /api/inspect/score`, `POST /api/scan`
- `GET /api/approvals/pending`, `POST /api/approvals/request`, `POST /api/approvals/{approval_id}/decide`
- `GET /telemetry/recent`, `GET /events/telemetry` (SSE), `WS /ws/telemetry`, `GET /api/telemetry/events`, `POST /api/telemetry/reset`
- `GET /api/rego/source`, `POST /api/rego/evaluate`, `POST /api/rego/reset`
- `POST /api/broker/subject`, `POST /api/broker/exchange`, `POST /api/broker/verify`, `POST /api/broker/revoke`
- `POST /api/canary/mint`, `GET /api/canary/list`, `POST /api/canary/scan`
- `GET /api/compliance/mapping`, `POST /api/compliance/export`, `POST /api/compliance/verify`

## Environment Variables

- `AIRLOCK_BROKER_SECRET` / `AIRLOCK_IDENTITY_SECRET`: HMAC-SHA256 signing secret (>= 16 chars; generated ephemerally per process if unset).
- `AIRLOCK_ADMIN_TOKEN`: Optional bearer/admin token enforcing auth (`401`/`403`) on mutating control-plane endpoints.
- `AIRLOCK_REQUIRE_AUTH`: Set `true` to enforce JWT capability verification on `/mcp` and admin endpoints.

## Layout

```text
├── src/airlock/        # Backend Python 3.12 runtime (organized by domain)
│   ├── auth/           # JWT & RFC 9068/8693 intent-bound ephemeral broker
│   ├── compliance/     # OWASP/SOC 2/ISO/DPDP/CERT-In mapper, Ed25519 exporter, Control Plane API
│   ├── deception/      # GhostTool decoy router & canary honey-token listener
│   ├── isolation/      # Linux seccomp-bpf, NO_NEW_PRIVS & RLIMIT process wrapper
│   ├── onnx/           # Tier 2 de-obfuscation normalizer & INT8 ONNX risk scorer
│   ├── policy/         # OPA/Rego stateful taint engine & HITL step-up approvals
│   ├── proxy/          # Tier 1 MCP JSON-RPC 2.0 proxy & SEP-1865 MCP App
│   ├── registry/       # SHA-256 canonical tool schema pinning registry
│   ├── scanner/        # 60-second repo & MCP config risk scanner
│   └── telemetry/      # Real-time WS/SSE/JSONL telemetry emitter
├── web/                # Frontend workbench UI & Node reverse proxy (:4173)
├── policies/           # OPA/Rego taint and compliance policies
├── isolation/          # Linux eBPF LSM C source, Makefile & seccomp profile
├── contracts/          # JSON Schemas & gRPC protobuf (onnx, telemetry, compliance)
├── manifests/          # SHA-256 tool pin manifests
├── models/             # Quantized INT8 ONNX semantic risk classifier
├── examples/           # Sample MCP, ONNX, and reproducible victim stack servers
├── scripts/            # 1-click unguarded vs protected 3-vector attack scripts
├── tests/              # Domain unit, integration, and eval harness tests
└── docs/               # Architecture, integration, and compliance specs
```

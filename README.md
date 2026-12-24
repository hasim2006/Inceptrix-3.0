# Airlock

Airlock is a runtime security proxy for AI agents using Model Context Protocol (MCP) tools. It sits between an agent and its MCP tool servers over `stdio` or HTTP/WebSocket, checks tool schemas and session state before execution, and routes suspicious or exfiltration-bound calls to decoy responses instead of letting them hit real systems.

## What it does

- **MCP Proxy (`src/airlock/proxy/`)**: Intercepts JSON-RPC 2.0 `tools/list` and `tools/call` traffic, plus serves an inline MCP App view (`ui://airlock/console.html`) over `resources/list` and `resources/read`.
- **Schema Pinning (`src/airlock/registry/`)**: Hashes each tool's name, description, and `inputSchema` with SHA-256 to catch tool definition tampering and unexpected arguments.
- **Stateful Taint & Approvals (`src/airlock/policy/`)**: Tracks per-agent taint across turns (`CLEAN` -> `TAINTED_INPUT` / `SENSITIVE_READ` -> `HIGH_RISK` / `COMPROMISED`) using rules in `policies/airlock_taint.rego` (or an OPA sidecar), with an operator step-up approval queue bound to exact tool arguments.
- **De-obfuscation & ONNX Scoring (`src/airlock/onnx/`)**: Strips zero-width characters, folds mixed-script homoglyphs, decodes nested Base64/Hex/URL payloads, and scores injection/exfiltration risk using deterministic span rules combined with a compact ~283 KB dynamic-INT8 hashed-feature 1D-CNN (`models/airlock_tier2_int8.onnx`, trained on a synthetic corpus in `src/airlock/onnx/model_builder.py`; see `docs/eval_results.md`).
- **Deception & Canaries (`src/airlock/deception/`)**: Sends drifted or blocked sink calls to synthetic decoy responses (`GhostToolRouter`) and watches outbound arguments for leaked canary tokens.
- **Ephemeral Auth (`src/airlock/auth/`)**: Issues short-lived, single-use, argument-bound JWT capability tokens (`at+jwt`) alongside standard bearer verification.
- **Compliance Exports (`src/airlock/compliance/`)**: Maps events to OWASP ASI01-ASI10, SOC 2, ISO 27001, India DPDP Rules 2025, and CERT-In 6-hour packets, signed with Ed25519 and SHA-256 hash chains.
- **Repo Scanner & CLI (`src/airlock/scanner/`, `src/airlock/cli.py`)**: Scans workspaces and `.mcp.json` files for plaintext keys, unpinned `npx -y`/`uvx` runners, and missing schema pins.
- **Process Isolation (`src/airlock/isolation/`, `isolation/`)**: Applies `RLIMIT`s, `PR_SET_NO_NEW_PRIVS`, and `seccomp-bpf` syscall filtering on Linux hosts, with compiled eBPF CO-RE source in `isolation/ebpf/`.
- **Web Console (`web/`)**: Local UI (`http://127.0.0.1:4173`) and reverse proxy backed by the Python FastAPI server (`http://127.0.0.1:8080`).

## Setup and Run

```bash
python -m pip install --no-build-isolation --no-deps -e .
python -m pytest -v

# Start backend proxy (:8080) and web console (:4173)
python -m airlock serve --host 127.0.0.1 --port 8080
node web/server.mjs
```

Other CLI commands (`airlock` or `tracebound`):

```bash
python -m airlock scan .
python -m airlock eval
python -m airlock wrap -- python examples/mcp/mock_mcp_server.py
python -m airlock monitor --url http://127.0.0.1:8080
python -m airlock benchmark --iterations 500
python -m airlock sandbox-check
```

On Windows you can also run `run-windows.bat`, or `./run-mac-linux.sh` on macOS/Linux.

## Main Endpoints (`:8080`)

- Health & posture: `GET /healthz`, `GET /ready`, `GET /isolation/status`
- MCP & pinning: `POST /mcp`, `GET /registry/pins`, `POST /registry/pin`, `GET /taint/{agent_id}`, `POST /taint/{agent_id}/reset`
- Inspection & scan: `POST /score`, `POST /v1/evaluate`, `POST /api/inspect/score`, `POST /api/scan`
- Approvals: `GET /api/approvals/pending`, `POST /api/approvals/request`, `POST /api/approvals/{approval_id}/decide`
- Telemetry: `GET /telemetry/recent`, `GET /events/telemetry`, `WS /ws/telemetry`, `GET /api/telemetry/events`, `POST /api/telemetry/reset`
- Policy, broker, canary, compliance: `/api/rego/*`, `/api/broker/*`, `/api/canary/*`, `/api/compliance/*`

## Environment Variables

- `AIRLOCK_BROKER_SECRET` / `AIRLOCK_IDENTITY_SECRET`: HMAC-SHA256 signing secret (at least 16 chars, generated per process if unset).
- `AIRLOCK_ADMIN_TOKEN`: Optional admin token required for mutating endpoints.
- `AIRLOCK_REQUIRE_AUTH`: Set `true` to enforce JWT auth on `/mcp` and admin routes.

## Layout

```text
├── src/airlock/        # Python 3.12 backend modules by domain
│   ├── auth/
│   ├── compliance/
│   ├── deception/
│   ├── isolation/
│   ├── onnx/
│   ├── policy/
│   ├── proxy/
│   ├── registry/
│   ├── scanner/
│   └── telemetry/
├── web/                # Frontend UI and Node reverse proxy
├── policies/           # Rego taint and compliance rules
├── isolation/          # Linux eBPF C source, Makefile, seccomp profile
├── contracts/          # JSON Schemas and gRPC proto definitions
├── manifests/          # SHA-256 tool pin manifests
├── models/             # Quantized INT8 ONNX model
├── examples/           # Sample MCP, ONNX, and victim stack servers
├── scripts/            # Unguarded vs protected attack demo scripts
├── tests/              # Unit, integration, and eval tests
└── docs/               # Architecture and integration notes
```

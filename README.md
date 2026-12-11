# AIRLOCK (INCEPTRIX 3.0)

**Safe Boundaries for Intelligence Unbound.**  
*Zero-Trust Runtime Containment, Active Deception & Compliance Plane for Autonomous AI Agents.*

## Core Ownership (Hasim — Core Systems & Kernel Security Architect)

- **Tier 1 MCP JSON-RPC 2.0 Interceptor Proxy**: Real-time stdio & HTTP/SSE proxy with sub-1ms fast-path evaluation and <20ms deep-path ONNX inspection.
- **SHA-256 Tool Schema Pinning Registry**: Canonical JSON (RFC 8785-style) tool schema fingerprinting to stop MCP rug-pulls, shadow redefinitions, and parameter tampering.
- **OPA/Rego Stateful Taint Engine**: Cross-turn information-flow tracking (`CLEAN` → `TAINTED_INPUT` / `SENSITIVE_READ` → `HIGH_RISK` / `COMPROMISED`) backed by `policies/airlock_taint.rego` with an embedded sub-millisecond deterministic evaluator and optional OPA REST sidecar.
- **GhostTool Active Deception Switch**: Routes drifted, unauthorized, or exfiltration-bound tool calls to realistic synthetic decoy payloads & honeytokens (`GHOST_ROUTE`) instead of crashing the agent loop, capturing attacker intent forensically.
- **Linux eBPF/seccomp Process & Socket Isolation Wrapper**: Kernel-level containment (`ebpf/airlock_lsm.bpf.c`, `ebpf/seccomp_profile.json`, `airlock.isolation.sandbox`) enforcing `NO_NEW_PRIVS`, syscall filtering, RLIMITs, and socket/exec monitoring on Linux with safe audit/simulation fallback on dev workstations.
- **Telemetry & Inter-Service Protocols**:
  - **Arnab's Dashboard**: Live structured JSON stream (`timestamp, agent_id, tool_name, schema_status, taint_state, decision, latency_ms`) over WebSocket (`/ws/telemetry`), SSE (`/events/telemetry`), REST (`/telemetry/recent`), and JSONL.
  - **Prabhav's ONNX Engine**: HTTP & gRPC contract (`proto/airlock_onnx.proto`) for semantic prompt-injection & payload risk scoring on tainted calls.
  - **Identity Broker**: Signed JWT/capability scope verification (`Authorization: Bearer ...` or `_airlock_token`).

## Quick Start

```bash
# Editable install (uses already installed Python dependencies)
python -m pip install --no-build-isolation --no-deps -e .

# Run full test suite
python -m pytest -v

# Start Tier 1 HTTP Proxy
python -m airlock serve --host 127.0.0.1 --port 8080

# Launch Backstage Console System Monitor (Stage Role)
python -m airlock monitor --url http://127.0.0.1:8080

# Run Latency Benchmark (fast-path & tainted-path)
python -m airlock benchmark --iterations 500
```

## Repository Layout

```text
airlock/
├── docs/                  # Architecture, Hour-18 integration, Stage Q&A defense
├── ebpf/                  # Linux eBPF LSM/cgroup C code, Makefile, seccomp JSON profile
├── examples/              # Sample pin manifests, mock MCP server, ONNX stub
├── policies/              # OPA/Rego stateful taint & compliance policy
├── proto/                 # gRPC protobuf contract for Prabhav's ONNX engine
├── schemas/               # JSON Schemas for telemetry, ONNX HTTP, and pin manifests
├── src/airlock/           # Production Python 3.12 runtime package
└── tests/                 # Unit, integration, negative auth/drift, & latency tests
```

# AIRLOCK

Zero-Trust Runtime Containment, Active Deception, and Compliance Plane for Autonomous AI Agents.

## Components

- **Tier 1 MCP Proxy**: JSON-RPC 2.0 interceptor (`stdio` and HTTP/SSE/WebSocket) with sub-millisecond fast-path evaluation.
- **SHA-256 Schema Pinning**: Canonical tool schema fingerprinting to detect MCP rug-pulls, shadow redefinitions, and parameter drift.
- **Stateful Taint Engine**: Cross-turn information-flow tracking (`CLEAN` -> `TAINTED_INPUT` / `SENSITIVE_READ` -> `HIGH_RISK` / `COMPROMISED`) backed by `policies/airlock_taint.rego` and optional OPA sidecar.
- **GhostTool Deception**: Routes drifted or exfiltration-bound calls to synthetic decoy payloads and honeytokens (`GHOST_ROUTE`).
- **Process Isolation**: Linux eBPF LSM (`isolation/ebpf/airlock_lsm.bpf.c`), seccomp profile (`isolation/seccomp/seccomp_profile.json`), `NO_NEW_PRIVS`, and RLIMIT containment with audit fallback on dev hosts.
- **Telemetry & Integrations**: Live structured events over `/ws/telemetry`, `/events/telemetry`, `/telemetry/recent`, and JSONL; JWT capability verification; optional HTTP/gRPC ONNX risk scoring.

## Quick Start

```bash
python -m pip install --no-build-isolation --no-deps -e .
python -m pytest -v
python -m airlock serve --host 127.0.0.1 --port 8080
python -m airlock monitor --url http://127.0.0.1:8080
python -m airlock benchmark --iterations 500
```

## Layout

```text
├── contracts/
│   ├── onnx/       # gRPC protobuf and JSON Schema for ONNX evaluation
│   └── telemetry/  # JSON Schema for telemetry handoff events
├── docs/           # Architecture and integration notes
├── examples/
│   ├── mcp/        # Sample stdio MCP server
│   └── onnx/       # Local ONNX inference test server
├── isolation/
│   ├── ebpf/       # Linux eBPF LSM/cgroup C source and Makefile
│   └── seccomp/    # Seccomp syscall denylist profile
├── manifests/      # SHA-256 tool pin manifests
├── policies/       # OPA/Rego taint policy
├── src/airlock/    # Domain-organized Python 3.12 runtime package
└── tests/
    ├── unit/       # Domain unit tests (auth, deception, isolation, policy, registry)
    └── integration/# End-to-end proxy, ONNX, WS, and stdio tests
```

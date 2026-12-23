# Airlock System Architecture

Runtime security proxy, taint tracking, deception routing, and compliance export architecture for MCP agents.

## 1. End-to-End Architecture

```mermaid
flowchart LR
    Agent["Autonomous AI Agent / MCP Client"] -->|"MCP JSON-RPC 2.0 (stdio / HTTP+SSE)"| Proxy["Tier 1 Airlock Proxy"]

    subgraph Tier1["Airlock Tier 1 Containment Plane (<1ms Fast Path)"]
        Proxy --> Identity["Identity Broker Verifier (JWT / Scopes)"]
        Proxy --> Pin["SHA-256 Schema Pinning Registry"]
        Proxy --> Taint["OPA / Rego Stateful Taint Engine"]
        Proxy --> Ghost["GhostTool Decoy Routing Switch"]
    end

    Proxy -->|"Tainted / Ambiguous Payloads (<20ms)"| ONNX["Local ONNX Engine (gRPC / HTTP)"]
    Proxy -->|"Allowed Calls Only"| Sandbox["eBPF LSM + seccomp-bpf Isolation Wrapper"]
    Sandbox --> Upstream["Upstream MCP Tool Server"]
    Ghost -->|"Synthetic Honey-Tokens & Fake Sinks"| Agent
    Proxy -.->|"Async Non-Blocking JSON Stream"| Dash["Telemetry Dashboard (WS / SSE / JSONL)"]
```

## 2. Inter-Service Contracts & Latency Budgets

| Boundary | Transport | Latency Target | Failure Mode |
| --- | --- | --- | --- |
| Agent ↔ Tier 1 Proxy | stdio newline JSON-RPC / HTTP `/mcp` | `< 1.0 ms` (fast path) | JSON-RPC `-32001` or `GHOST_ROUTE` |
| Proxy ↔ Schema Registry | In-memory SHA-256 map (`O(1)`) | `< 0.05 ms` | `DRIFT_DETECTED` → `GHOST_ROUTE` or `DENY` |
| Proxy ↔ Stateful Taint Engine | In-process Rego-aligned evaluator / OPA REST | `< 0.15 ms` (local) / `< 3 ms` (OPA) | Fail-closed (`HIGH_RISK`) |
| Proxy ↔ Local ONNX Engine | HTTP `/v1/evaluate` or gRPC `OnnxRiskService` | `< 15 ms` timeout (`< 20 ms` total) | Circuit-breaker → fallback to GhostTool |
| Proxy ↔ Identity Broker | Local JWKS/HS256 verify + `/v1/introspect` | `< 0.2 ms` | Fail-closed `401`/`DENY` |
| Proxy → Telemetry Dashboard | WebSocket `/ws/telemetry`, SSE `/events/telemetry`, JSONL | Non-blocking (`< 0.05 ms` enqueue) | Drop-oldest bounded ring buffer |
| Sandbox ↔ Upstream Tool | Linux eBPF LSM + seccomp-bpf + RLIMITs | Kernel inline (`ns` scale) | `EPERM` / `SIGSYS` kill on violation |

## 3. Handoff Telemetry Schema

Every tool interception emits an immutable JSON event:

```json
{
  "timestamp": "2026-12-11T00:18:50.123456Z",
  "agent_id": "agent-alpha-01",
  "tool_name": "http_post",
  "schema_status": "MATCH",
  "taint_state": "SENSITIVE_READ",
  "decision": "GHOST_ROUTE",
  "latency_ms": 0.412,
  "request_id": "req-91a4f",
  "reason": "Taint violation: SENSITIVE_READ cannot invoke sink http_post",
  "ghost_tool_used": true,
  "onnx_score": 0.94
}
```

## 4. Defense-in-Depth Threat Model

1. **MCP Rug-Pull / Tool Poisoning**: Upstream MCP servers dynamically mutating tool descriptions or `inputSchema` after approval. Stopped immediately by canonical SHA-256 pinning (`schema_status = DRIFT_DETECTED`).
2. **Cross-Turn Data Exfiltration (Lethal Trifecta)**: Agent reads untrusted external data (`TAINTED_INPUT`) or local secrets (`SENSITIVE_READ`), then attempts an external sink (`http_post`, `send_email`, `shell_exec`). Stopped by stateful OPA/Rego taint transitions + ONNX semantic inspection.
3. **Prompt Injection inside Tool Outputs**: Untrusted tool outputs are normalized (zero-width stripping, mixed-script homoglyph folding, bounded Base64/Hex/URL decoding) and scored by deterministic span rules combined with `models/airlock_tier2_int8.onnx` — a compact ~283 KB dynamic-INT8 hashed-feature 1D-CNN (`AirlockRiskNet`, 8,192 hashed n-gram buckets, 128-feature sliding-window CPU inference trained offline on a synthetic corpus, rather than a 22M-parameter transformer). See `docs/eval_results.md` for held-out recall, FPR, and latency benchmarks.
4. **Kernel Escape / Lateral Movement**: Even if a tool process is allowed, on Linux the sandbox sets `PR_SET_NO_NEW_PRIVS`, applies `RLIMIT_AS`/`RLIMIT_NOFILE`, and enforces a classic `seccomp-bpf` filter blocking `ptrace`/`mount`/`bpf`/`unshare` at syscall entry (`EPERM`). A CO-RE eBPF object (`isolation/ebpf/airlock_lsm.bpf.o`, `lsm/bprm_check_security` + `cgroup/connect4`) is compiled for BPF-LSM-enabled Linux hosts; Windows hosts run in `SIMULATED_AUDIT` mode.
5. **Active Deception (GhostTool)**: Rather than returning a blunt error that tips off an adaptive prompt-injected agent to retry a different bypass, `GHOST_ROUTE` feeds realistic honey-tokens and fake HTTP 200 acknowledgments while alerting SOC analysts in real time.

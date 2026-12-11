# Airlock System Architecture (INCEPTRIX 3.0)

**Tagline:** *Safe Boundaries for Intelligence Unbound.*  
**Architect:** Hasim (Core Systems & Kernel Security Architect)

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

    Proxy -->|"Tainted / Ambiguous Payloads (<20ms)"| ONNX["Prabhav's Local ONNX Engine (gRPC / HTTP)"]
    Proxy -->|"Allowed Calls Only"| Sandbox["eBPF LSM + seccomp-bpf Isolation Wrapper"]
    Sandbox --> Upstream["Upstream MCP Tool Server"]
    Ghost -->|"Synthetic Honey-Tokens & Fake Sinks"| Agent
    Proxy -.->|"Async Non-Blocking JSON Stream"| Dash["Arnab's Compliance Dashboard (WS / SSE / JSONL)"]
```

## 2. Inter-Service Contracts & Latency Budgets

| Boundary | Transport | Latency Target | Failure Mode |
| --- | --- | --- | --- |
| Agent ↔ Tier 1 Proxy | stdio newline JSON-RPC / HTTP `/mcp` | `< 1.0 ms` (fast path) | JSON-RPC `-32001` or `GHOST_ROUTE` |
| Proxy ↔ Schema Registry | In-memory SHA-256 map (`O(1)`) | `< 0.05 ms` | `DRIFT_DETECTED` → `GHOST_ROUTE` or `DENY` |
| Proxy ↔ Stateful Taint Engine | In-process Rego-aligned evaluator / OPA REST | `< 0.15 ms` (local) / `< 3 ms` (OPA) | Fail-closed (`HIGH_RISK`) |
| Proxy ↔ Prabhav's ONNX Engine | HTTP `/v1/evaluate` or gRPC `OnnxRiskService` | `< 15 ms` timeout (`< 20 ms` total) | Circuit-breaker → fallback to GhostTool |
| Proxy ↔ Identity Broker | Local JWKS/HS256 verify + `/v1/introspect` | `< 0.2 ms` | Fail-closed `401`/`DENY` |
| Proxy → Arnab's Dashboard | WebSocket `/ws/telemetry`, SSE `/events/telemetry`, JSONL | Non-blocking (`< 0.05 ms` enqueue) | Drop-oldest bounded ring buffer |
| Sandbox ↔ Upstream Tool | Linux eBPF LSM + seccomp-bpf + RLIMITs | Kernel inline (`ns` scale) | `EPERM` / `SIGSYS` kill on violation |

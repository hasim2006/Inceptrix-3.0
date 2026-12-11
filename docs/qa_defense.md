# Stage Q&A Technical Defense Notes (Hasim)

### Q1: Why intercept at the MCP JSON-RPC layer instead of inside the LLM prompt?
Prompt guardrails are probabilistic and live in the same context window as attacker data. Airlock operates **out-of-band** at the tool boundary (stdio / HTTP JSON-RPC 2.0), making policy enforcement, SHA-256 schema verification, and taint tracking deterministic and unbypassable by prompt injection.

### Q2: How do you achieve sub-1ms Tier 1 latency while running OPA/Rego and ONNX?
We use a **two-tier fast/slow path**:
- **Tier 1 (<1 ms)**: Canonical SHA-256 dict lookup (`O(1)`), in-memory stateful taint state machine mirrored 1:1 with `policies/airlock_taint.rego`, and instant GhostTool switching.
- **Tier 2 (<20 ms)**: Only invoked asynchronously/selectively when the agent's taint state is non-`CLEAN` or a payload crosses a risk threshold—keeping clean tool calls under 1 ms.

### Q3: How does Linux eBPF + seccomp isolation work alongside the proxy?
The proxy enforces **semantic & protocol** containment; `airlock/isolation/sandbox.py` + `isolation/ebpf/airlock_lsm.bpf.c` enforce **OS/kernel** containment on Linux:
1. `PR_SET_NO_NEW_PRIVS` blocks privilege escalation (`setuid`/`setgid`).
2. `seccomp-bpf` (`isolation/seccomp/seccomp_profile.json`) filters dangerous syscalls (`ptrace`, `mount`, `kexec_load`, `init_module`, `bpf`) at syscall entry with zero user-space round-trips.
3. eBPF LSM (`lsm/bprm_check_security`) and `cgroup/connect4` hooks audit/block unauthorized subprocess spawns and outbound raw sockets before packets leave the container.

### Q4: Why GhostTool (`GHOST_ROUTE`) instead of just returning HTTP 403 / JSON-RPC Error?
Autonomous agents retry on errors and probe alternative tools. GhostTool returns a valid JSON-RPC `result` containing **synthetic honey-tokens** (e.g. `AKIA-AIRLOCK-DECOY-...`) or fake exfiltration ACKs. The compromised agent believes it succeeded and stops probing, while SOC/Arnab's dashboard logs the exact exfiltration payload and honey-token fingerprint.

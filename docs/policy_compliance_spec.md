# Airlock Technical Policy, Identity & Compliance Specification

**Owner:** Security Policy, Identity & Compliance Engineering (INCEPTRIX 3.0)  
**Handoff Consumers:** Tier 1 Proxy & Isolation (Hasim), Local ONNX & Telemetry (Arnab)

---

## 1. Stateful OPA/Rego Lethal Trifecta Policy

Airlock enforces deterministic, fail-closed control-flow boundaries in [`policies/airlock_taint.rego`](../policies/airlock_taint.rego) and [`policies/airlock_compliance.rego`](../policies/airlock_compliance.rego).

### Taint Lattice
Sessions start at `CLEAN` and transition monotonically (never downgraded within an active session):
- `CLEAN` → `TAINTED_INPUT` on untrusted external read (`web_fetch`, `read_email`, `scrape_url`, `fetch_issue`, `browse_page`)
- `CLEAN` / `TAINTED_INPUT` → `SENSITIVE_READ` on secret/credential access (`read_secret`, `read_env`, `dump_credentials`, `query_secrets_db`, `read_private_file`)
- `TAINTED_INPUT` / `SENSITIVE_READ` + exfiltration sink (`http_post`, `send_email`, `webhook_send`, `shell_exec`, `upload_file`, `dns_lookup`) → `GHOST_ROUTE` (`next_taint = HIGH_RISK`)
- `schema_status == DRIFT_DETECTED` or `CANARY_TRIGGERED` → `GHOST_ROUTE` (`next_taint = COMPROMISED`, permanent session trap)

---

## 2. RFC 9068 / 8693 Ephemeral Credential Broker & Intent Binding

Implemented in `src/airlock/auth/ephemeral_broker.py`:
1. **RFC 9068 Subject Access Token (`at+jwt`)**: Validates `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, and `allowed_tools`.
2. **RFC 8693 Token Exchange (`urn:ietf:params:oauth:grant-type:token-exchange`)**: Exchanges a broad session token for a single-task downstream capability token with:
   - Downscoped `scope = mcp:tool:<tool_name>` and `allowed_tools = [tool_name]`
   - Short TTL (`5s–300s`, default `60s`)
   - Unique `jti` enforced against replay (`max_uses = 1`)
   - Optional `act` delegation claim for multi-agent handoffs (ASI07)
3. **Intent-Bound Capability Digest**: `intent_digest = SHA256(canonical_json(tool_name, arg_keys, args))`. Any parameter tampering between token exchange and tool invocation fails closed with `BrokerError`.

---

## 3. GhostTool Canary Honey-Token Generator & Tripwire Listener

Implemented in `src/airlock/deception/canary_listener.py`:
- Issues watermarked decoys (`AKIA-AIRLOCK-CANARY-*`, `AIRLOCK-CANARY-SECRET-*`, `DB-HONEY-TOKEN-*`, `ACK-CANARY-SINK-*`).
- Tracks `(canary_id, agent_id, session_id, tool_name, fingerprint_sha256)`.
- Scans outbound MCP payloads (`scan_payload`) and emits `CanaryTripwireAlert` records tagged with OWASP `ASI10`, `ASI08` and `cert_in_reportable = true`.

---

## 4. Regulatory Mapping & Dual-Mode Signed Exporter

Master schema: [`contracts/compliance/owasp_asi_dpdp_mapping.json`](../contracts/compliance/owasp_asi_dpdp_mapping.json)  
Export schema: [`contracts/compliance/compliance_export.schema.json`](../contracts/compliance/compliance_export.schema.json)

| Airlock Signal | OWASP Agentic 2026 | SOC 2 TSC | ISO/IEC 27001:2022 | India DPDP Rules 2025 | CERT-In (6h SLA) |
| --- | --- | --- | --- | --- | --- |
| `DRIFT_DETECTED` | ASI02, ASI04, ASI10 | CC6.6, CC8.1, CC9.2 | A.8.9, A.8.25, A.5.19 | Rule 6(1)(b), Rule 6(1)(d) | Reportable (6h) |
| `GHOST_ROUTE` (Lethal Trifecta) | ASI01, ASI08, ASI10 | C1.1, CC7.2, CC7.3 | A.8.2, A.8.12, A.5.24 | Rule 6(1)(a), Rule 7 (72h) | Reportable (6h) |
| `AUTH_FAILURE` / Intent Mismatch | ASI03, ASI07 | CC6.1, CC6.2, CC6.3 | A.5.15, A.8.5, A.8.24 | Rule 6(1)(c), Rule 6(1)(e) | Reportable (6h) |
| `shell_exec` Blocked | ASI05, ASI01 | CC6.8, CC7.1 | A.8.7, A.8.20 | Rule 6(1)(a) | Reportable (6h) |
| `CANARY_TRIGGERED` | ASI10, ASI08 | CC7.3, CC7.4, CC7.5 | A.5.24, A.5.25, A.5.28 | Rule 7, Rule 6(1)(f) | Reportable (6h) |

### Dual-Mode Export (`src/airlock/compliance/exporter.py`)
- **Mode 1 (`AUDIT_DOSSIER`)**: Hash-chained (`prev_hash_sha256` -> `chain_hash_sha256`) event ledger enriched with OWASP/SOC 2/ISO 27001/DPDP controls and signed with **Ed25519**.
- **Mode 2 (`CERT_IN_6H_PACKET`)**: Adds a dedicated `cert_in_packet` with `first_detected_at`, `six_hour_deadline_utc`, `sla_status`, `affected_agents`, `indicators_of_compromise`, `containment_actions`, and `dpdp_rule7_intimation_required`.

### Handoff Usage for Hasim & Arnab
```python
from airlock.compliance import ComplianceExporter, ComplianceMapper, ExportMode

mapper = ComplianceMapper()
enriched = mapper.classify_event(telemetry_event)
bundle = ComplianceExporter(mapper=mapper).export(
    events=recent_events,
    mode=ExportMode.CERT_IN_6H_PACKET,
)
```

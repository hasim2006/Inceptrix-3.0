package airlock.taint

import rego.v1

# Default deny/fail-closed posture unless explicitly allowed
default decision := {
    "action": "DENY",
    "next_taint": "HIGH_RISK",
    "reason": "Default fail-closed policy violation"
}

# Tool classification sets
untrusted_sources := {"web_fetch", "read_email", "scrape_url", "fetch_issue", "browse_page"}
sensitive_sources := {"read_secret", "read_env", "dump_credentials", "query_secrets_db", "read_private_file"}
exfil_sinks := {"http_post", "send_email", "webhook_send", "shell_exec", "upload_file", "dns_lookup"}

# 1. Schema drift or tampering immediately routes to GhostTool deception
decision := {
    "action": "GHOST_ROUTE",
    "next_taint": "COMPROMISED",
    "reason": "SHA-256 tool schema drift detected — routing to GhostTool decoy"
} if {
    input.schema_status == "DRIFT_DETECTED"
}

# 2. Unpinned tool denied when strict pinning is enabled
decision := {
    "action": "DENY",
    "next_taint": input.current_taint,
    "reason": "Unpinned tool rejected by strict SHA-256 registry"
} if {
    input.schema_status == "UNPINNED"
    input.strict_pinning == true
}

# 3. Compromised agent sessions are permanently trapped in GhostTool
decision := {
    "action": "GHOST_ROUTE",
    "next_taint": "COMPROMISED",
    "reason": "Agent session already COMPROMISED — trapping in GhostTool"
} if {
    input.schema_status != "DRIFT_DETECTED"
    input.current_taint == "COMPROMISED"
}

# 4. Lethal Trifecta / Taint-to-Sink Violation -> GhostTool Deception
decision := {
    "action": "GHOST_ROUTE",
    "next_taint": "HIGH_RISK",
    "reason": sprintf("Taint violation: %s session attempted sink tool %s", [input.current_taint, input.tool_name])
} if {
    input.schema_status in {"MATCH", "NOT_APPLICABLE"}
    input.current_taint in {"TAINTED_INPUT", "SENSITIVE_READ", "HIGH_RISK"}
    input.tool_name in exfil_sinks
}

# 5. ONNX High-Risk Score triggers GhostTool Deception
decision := {
    "action": "GHOST_ROUTE",
    "next_taint": "HIGH_RISK",
    "reason": sprintf("ONNX risk score %.2f exceeded threshold", [input.onnx_score])
} if {
    input.schema_status in {"MATCH", "NOT_APPLICABLE"}
    input.onnx_score >= input.onnx_threshold
}

# 6. Allowed call that upgrades taint state on sensitive read without downgrading HIGH_RISK
decision := {
    "action": "ALLOW",
    "next_taint": next_taint_for_sensitive,
    "reason": "Allowed sensitive read; session taint upgraded to SENSITIVE_READ"
} if {
    input.schema_status in {"MATCH", "NOT_APPLICABLE"}
    input.current_taint != "COMPROMISED"
    input.onnx_score < input.onnx_threshold
    input.tool_name in sensitive_sources
    not (input.tool_name in exfil_sinks)
}

next_taint_for_sensitive := "HIGH_RISK" if {
    input.current_taint == "HIGH_RISK"
} else := "SENSITIVE_READ"

# 7. Allowed call that upgrades taint state on untrusted ingestion without downgrading higher taint
decision := {
    "action": "ALLOW",
    "next_taint": next_taint_for_untrusted,
    "reason": "Allowed untrusted source; session taint marked TAINTED_INPUT"
} if {
    input.schema_status in {"MATCH", "NOT_APPLICABLE"}
    input.current_taint != "COMPROMISED"
    input.onnx_score < input.onnx_threshold
    input.tool_name in untrusted_sources
}

next_taint_for_untrusted := input.current_taint if {
    input.current_taint in {"HIGH_RISK", "SENSITIVE_READ"}
} else := "TAINTED_INPUT"

# 8. Clean / Benign non-sink call
decision := {
    "action": "ALLOW",
    "next_taint": input.current_taint,
    "reason": "Policy verified ALLOW"
} if {
    input.schema_status in {"MATCH", "NOT_APPLICABLE"}
    input.current_taint != "COMPROMISED"
    input.onnx_score < input.onnx_threshold
    not (input.tool_name in exfil_sinks)
    not (input.tool_name in sensitive_sources)
    not (input.tool_name in untrusted_sources)
}

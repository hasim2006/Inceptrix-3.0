package airlock.compliance

import rego.v1

# Intent-bound token & regulatory compliance enrichment policy
# Complements policies/airlock_taint.rego without altering Tier 1 fast-path contract.

default allow_intent := false

default compliance_classification := {
    "owasp_controls": ["ASI01"],
    "dpdp_rule6_safeguard": true,
    "cert_in_reportable": false,
    "severity": "LOW"
}

# 1. RFC 9068 / 8693 Intent-Bound Token Validation
allow_intent if {
    input.token.aud == "airlock-mcp-proxy"
    input.token.exp > input.now_unix
    input.token.jti != ""
    not (input.token.jti in input.revoked_jtis)
    input.tool_name in input.token.allowed_tools
    input.token.intent_digest == input.request_intent_digest
}

# 2. Lethal Trifecta + Schema Drift -> Critical OWASP / DPDP / CERT-In Escalation
compliance_classification := {
    "owasp_controls": ["ASI02", "ASI04", "ASI10"],
    "soc2_controls": ["CC6.6", "CC8.1"],
    "iso27001_controls": ["A.8.9", "A.8.25"],
    "dpdp_2025": ["Rule 6(1)(b)", "Rule 7"],
    "cert_in_reportable": true,
    "cert_in_sla_hours": 6,
    "severity": "CRITICAL"
} if {
    input.schema_status == "DRIFT_DETECTED"
}

compliance_classification := {
    "owasp_controls": ["ASI01", "ASI08", "ASI10"],
    "soc2_controls": ["C1.1", "CC7.2", "CC7.3"],
    "iso27001_controls": ["A.8.12", "A.5.24"],
    "dpdp_2025": ["Rule 6(1)(a)", "Rule 7"],
    "cert_in_reportable": true,
    "cert_in_sla_hours": 6,
    "severity": "CRITICAL"
} if {
    input.schema_status != "DRIFT_DETECTED"
    input.decision == "GHOST_ROUTE"
}

compliance_classification := {
    "owasp_controls": ["ASI03"],
    "soc2_controls": ["CC6.1", "CC6.2", "CC6.3"],
    "iso27001_controls": ["A.5.15", "A.8.5"],
    "dpdp_2025": ["Rule 6(1)(c)"],
    "cert_in_reportable": true,
    "cert_in_sla_hours": 6,
    "severity": "HIGH"
} if {
    input.event_type == "AUTH_FAILURE"
}

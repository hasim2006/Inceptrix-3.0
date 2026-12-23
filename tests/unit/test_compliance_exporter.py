"""Unit tests for OWASP/DPDP mapping and Dual-Mode Signed Compliance Exporter."""

from __future__ import annotations

from airlock.compliance import (
    ComplianceExporter,
    ComplianceMapper,
    ExportMode,
    verify_signed_export,
)
from airlock.deception.canary_listener import GhostCanaryListener
from airlock.models import Decision, SchemaStatus, TaintState, TelemetryEvent


def test_dual_mode_signed_compliance_export_and_tamper_detection() -> None:
    mapper = ComplianceMapper()
    exporter = ComplianceExporter(mapper=mapper)
    listener = GhostCanaryListener()
    canary = listener.mint_canary(agent_id="agent-demo", tool_name="read_secret", family="secret")
    alerts = listener.scan_payload({"body": canary.token_value}, observed_in_tool="http_post")

    events = [
        TelemetryEvent(
            agent_id="agent-demo",
            tool_name="calculator_add",
            schema_status=SchemaStatus.MATCH,
            taint_state=TaintState.CLEAN,
            decision=Decision.ALLOW,
            latency_ms=0.25,
            request_id="r-1",
            reason="Policy verified ALLOW",
        ),
        TelemetryEvent(
            agent_id="agent-demo",
            tool_name="http_post",
            schema_status=SchemaStatus.DRIFT_DETECTED,
            taint_state=TaintState.COMPROMISED,
            decision=Decision.GHOST_ROUTE,
            latency_ms=0.41,
            request_id="r-2",
            reason="SHA-256 tool schema drift detected",
            ghost_tool_used=True,
        ),
    ]

    dossier = exporter.export(events=events, mode=ExportMode.AUDIT_DOSSIER)
    assert dossier["mode"] == "AUDIT_DOSSIER"
    assert dossier["cert_in_packet"] is None
    assert verify_signed_export(dossier) is True

    cert_in = exporter.export(
        events=events,
        mode=ExportMode.CERT_IN_6H_PACKET,
        canary_alerts=[a.to_dict() for a in alerts],
        reporting_entity="Bengaluru FinTech AI Ops",
    )
    assert cert_in["mode"] == "CERT_IN_6H_PACKET"
    assert cert_in["cert_in_packet"] is not None
    assert cert_in["cert_in_packet"]["dpdp_rule7_intimation_required"] is True
    assert "ASI02" in cert_in["summary"]["owasp_controls_triggered"]
    assert verify_signed_export(cert_in) is True

    # Tampering invalidates Ed25519 signature
    cert_in["summary"]["critical_incidents"] = 999
    assert verify_signed_export(cert_in) is False

    # Re-signing with an untrusted attacker Ed25519 key must fail pinned-key verification
    attacker_exporter = ComplianceExporter(mapper=mapper)
    forged = attacker_exporter.export(events=events, mode=ExportMode.CERT_IN_6H_PACKET)
    assert verify_signed_export(forged, trusted_public_key_pem=exporter.public_key_pem) is False
    assert (
        verify_signed_export(forged, trusted_public_key_pem=attacker_exporter.public_key_pem)
        is True
    )

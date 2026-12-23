"""OWASP ASI01-ASI10, SOC 2, ISO 27001, India DPDP 2025, and CERT-In control mapper."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from airlock.models import TelemetryEvent

DEFAULT_MAPPING_PATH = (
    Path(__file__).resolve().parents[3]
    / "contracts"
    / "compliance"
    / "owasp_asi_dpdp_mapping.json"
)


class ComplianceMapper:
    """Maps Airlock telemetry events to global & Indian regulatory compliance controls."""

    def __init__(self, mapping_path: Path | None = None) -> None:
        path = mapping_path or DEFAULT_MAPPING_PATH
        self.raw_spec: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        self.controls: dict[str, dict[str, Any]] = self.raw_spec.get("controls", {})
        self.routing_table: dict[str, list[str]] = self.raw_spec.get("event_routing_table", {})

    def classify_event(self, event: TelemetryEvent | dict[str, Any]) -> dict[str, Any]:
        """Enrich a TelemetryEvent with matched OWASP, SOC 2, ISO 27001, DPDP, and CERT-In tags."""
        ev = event.model_dump(mode="json") if isinstance(event, TelemetryEvent) else dict(event)

        matched_ids: list[str] = []
        schema_status = str(ev.get("schema_status", ""))
        taint_state = str(ev.get("taint_state", ""))
        decision = str(ev.get("decision", ""))
        tool_name = str(ev.get("tool_name", ""))
        reason = str(ev.get("reason", ""))
        ghost_used = bool(ev.get("ghost_tool_used", False))

        if schema_status == "DRIFT_DETECTED":
            matched_ids.extend(self.routing_table.get("DRIFT_DETECTED", ["ASI02", "ASI04"]))
        elif schema_status == "UNPINNED" and decision == "DENY":
            matched_ids.extend(["ASI04", "ASI02"])

        if decision == "GHOST_ROUTE" or ghost_used:
            matched_ids.extend(self.routing_table.get("GHOST_ROUTE", ["ASI01", "ASI08", "ASI10"]))

        if "Unauthorized" in reason or "capability token" in reason.lower():
            matched_ids.extend(self.routing_table.get("AUTH_FAILURE", ["ASI03"]))

        if tool_name in {"shell_exec", "bash", "exec"} and decision in {"DENY", "GHOST_ROUTE"}:
            matched_ids.extend(self.routing_table.get("SHELL_EXEC_BLOCKED", ["ASI05"]))

        if taint_state == "SENSITIVE_READ":
            matched_ids.extend(self.routing_table.get("SENSITIVE_READ", ["ASI06", "ASI08"]))
        elif taint_state == "TAINTED_INPUT":
            matched_ids.extend(self.routing_table.get("TAINTED_INPUT", ["ASI01", "ASI06"]))
        elif taint_state == "COMPROMISED":
            matched_ids.append("ASI10")

        if not matched_ids:
            matched_ids.append("ASI01")

        # Preserve insertion order while deduplicating
        unique_ids = list(dict.fromkeys(cid for cid in matched_ids if cid in self.controls))

        soc2: list[str] = []
        iso27001: list[str] = []
        dpdp: list[str] = []
        cert_in_reportable = False
        highest_severity = "LOW"
        sev_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

        for cid in unique_ids:
            ctrl = self.controls[cid]
            soc2.extend(ctrl.get("soc2", []))
            iso27001.extend(ctrl.get("iso27001", []))
            dpdp.extend(ctrl.get("dpdp_2025", []))
            if ctrl.get("cert_in", {}).get("reportable"):
                cert_in_reportable = True
            c_sev = ctrl.get("severity", "LOW")
            if sev_rank.get(c_sev, 0) > sev_rank.get(highest_severity, 0):
                highest_severity = c_sev

        if decision == "ALLOW" and taint_state == "CLEAN":
            cert_in_reportable = False
            highest_severity = "INFO"

        return {
            "event": ev,
            "compliance": {
                "owasp_asi_controls": unique_ids,
                "soc2_controls": list(dict.fromkeys(soc2)),
                "iso27001_controls": list(dict.fromkeys(iso27001)),
                "dpdp_2025_obligations": list(dict.fromkeys(dpdp)),
                "cert_in_reportable": cert_in_reportable,
                "cert_in_sla_hours": 6 if cert_in_reportable else None,
                "severity": highest_severity,
            },
        }

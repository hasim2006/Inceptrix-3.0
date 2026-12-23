"""Dual-mode Ed25519 + SHA-256 hash-chained Compliance Exporter."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from airlock.compliance.mapper import ComplianceMapper
from airlock.models import TelemetryEvent


class ExportMode(str, Enum):
    AUDIT_DOSSIER = "AUDIT_DOSSIER"
    CERT_IN_6H_PACKET = "CERT_IN_6H_PACKET"


def _canonical_json(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _parse_utc(ts: str) -> datetime:
    cleaned = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)


def verify_signed_export_detail(
    bundle: dict[str, Any],
    trusted_public_key_pem: str | None = None,
) -> tuple[bool, str]:
    """Verify SHA-256 digest, Ed25519 signature, and optional pinned issuer public key."""
    sig_block = bundle.get("signature")
    if not isinstance(sig_block, dict) or sig_block.get("algorithm") != "Ed25519":
        return False, "Missing or unsupported Ed25519 signature block"

    unsigned = {k: v for k, v in bundle.items() if k != "signature"}
    canonical = _canonical_json(unsigned)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if actual_sha != sig_block.get("payload_sha256"):
        return False, "SHA-256 payload digest mismatch (ledger tampered after signing)"

    try:
        raw_pem = sig_block["public_key_pem"]
        if not isinstance(raw_pem, str):
            return False, "Invalid public key format"
        if trusted_public_key_pem is not None and not hmac.compare_digest(
            raw_pem.strip(), trusted_public_key_pem.strip()
        ):
            return False, "Untrusted signing public key (does not match pinned issuer key)"

        public_key = serialization.load_pem_public_key(raw_pem.encode("utf-8"))
        if not isinstance(public_key, Ed25519PublicKey):
            return False, "Unsupported public key algorithm"
        signature = base64.b64decode(sig_block["sig_b64"])
        public_key.verify(signature, canonical)
        return True, "Ed25519 signature and SHA-256 digest verified"
    except (KeyError, ValueError, TypeError, AttributeError, InvalidSignature):
        return False, "Invalid Ed25519 signature"


def verify_signed_export(
    bundle: dict[str, Any],
    trusted_public_key_pem: str | None = None,
) -> bool:
    """Verify payload SHA-256 integrity, Ed25519 signature, and optional pinned issuer key."""
    ok, _ = verify_signed_export_detail(bundle, trusted_public_key_pem=trusted_public_key_pem)
    return ok


class ComplianceExporter:
    """Generates tamper-evident, Ed25519-signed compliance and CERT-In 6-hour packets."""

    def __init__(
        self,
        mapper: ComplianceMapper | None = None,
        private_key: Ed25519PrivateKey | None = None,
        issuer: str = "Airlock Compliance Plane (INCEPTRIX 3.0)",
    ) -> None:
        self.mapper = mapper or ComplianceMapper()
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self.issuer = issuer
        self.public_key_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        self.key_id = hashlib.sha256(self.public_key_pem.encode("utf-8")).hexdigest()[:16]

    def export(
        self,
        events: list[TelemetryEvent | dict[str, Any]],
        mode: ExportMode = ExportMode.AUDIT_DOSSIER,
        canary_alerts: list[dict[str, Any]] | None = None,
        reporting_entity: str = "Airlock Protected Enterprise Tenant",
    ) -> dict[str, Any]:
        """Build, hash-chain, and Ed25519-sign a dual-mode compliance export bundle."""
        alerts = canary_alerts or []
        mapped_events: list[dict[str, Any]] = []
        prev_hash = "0" * 64
        owasp_triggered: set[str] = set()
        blocked_or_deceived = 0
        critical_incidents = 0
        reportable_timestamps: list[datetime] = []
        affected_agents: set[str] = set()
        containment_actions: set[str] = set()

        for raw in events:
            enriched = self.mapper.classify_event(raw)
            ev = enriched["event"]
            comp = enriched["compliance"]

            entry_core = {"prev_hash": prev_hash, "event": ev, "compliance": comp}
            entry_hash = hashlib.sha256(_canonical_json(entry_core)).hexdigest()
            enriched["chain_hash_sha256"] = entry_hash
            enriched["prev_hash_sha256"] = prev_hash
            prev_hash = entry_hash
            mapped_events.append(enriched)

            decision = ev.get("decision")
            if decision in {"DENY", "GHOST_ROUTE"}:
                blocked_or_deceived += 1
                affected_agents.add(str(ev.get("agent_id", "unknown")))
                containment_actions.add(f"{decision} on {ev.get('tool_name', 'unknown')}")
                owasp_triggered.update(comp["owasp_asi_controls"])

            if comp["severity"] == "CRITICAL":
                critical_incidents += 1

            if comp["cert_in_reportable"] and ev.get("timestamp"):
                try:
                    reportable_timestamps.append(_parse_utc(str(ev["timestamp"])))
                except ValueError:
                    pass

        for al in alerts:
            owasp_triggered.update(al.get("owasp_controls", ["ASI10", "ASI08"]))
            affected_agents.add(str(al.get("attributed_agent_id", "unknown")))
            containment_actions.add(f"CANARY_TRIPWIRE ({al.get('token_value', 'canary')})")
            critical_incidents += 1

        now_utc = datetime.now(timezone.utc)
        first_detected = min(reportable_timestamps) if reportable_timestamps else now_utc
        deadline = first_detected + timedelta(hours=6)
        sla_status = "WITHIN_6H_SLA" if now_utc <= deadline else "SLA_EXCEEDED"

        cert_in_packet: dict[str, Any] | None = None
        if mode == ExportMode.CERT_IN_6H_PACKET:
            iocs = [al.get("token_value", "") for al in alerts if al.get("token_value")]
            for me in mapped_events:
                if me["event"].get("schema_status") == "DRIFT_DETECTED":
                    iocs.append(f"schema_drift:{me['event'].get('tool_name')}")
            cert_in_packet = {
                "reporting_entity": reporting_entity,
                "first_detected_at": first_detected.isoformat().replace("+00:00", "Z"),
                "six_hour_deadline_utc": deadline.isoformat().replace("+00:00", "Z"),
                "sla_status": sla_status,
                "incident_types": sorted(owasp_triggered),
                "affected_agents": sorted(affected_agents),
                "indicators_of_compromise": sorted(set(iocs)),
                "containment_actions": sorted(containment_actions),
                "dpdp_rule7_intimation_required": critical_incidents > 0 or len(alerts) > 0,
            }

        bundle: dict[str, Any] = {
            "export_id": f"exp-{uuid.uuid4().hex[:12]}",
            "mode": mode.value,
            "generated_at": now_utc.isoformat().replace("+00:00", "Z"),
            "issuer": self.issuer,
            "frameworks": [
                "OWASP_ASI_2026",
                "SOC2_TSC",
                "ISO_27001_2022",
                "INDIA_DPDP_2025",
                "CERT_IN_2022",
            ],
            "chain_head_sha256": prev_hash,
            "summary": {
                "total_events": len(mapped_events),
                "blocked_or_deceived": blocked_or_deceived,
                "critical_incidents": critical_incidents,
                "canary_triggers": len(alerts),
                "owasp_controls_triggered": sorted(owasp_triggered),
            },
            "cert_in_packet": cert_in_packet,
            "canary_alerts": alerts,
            "mapped_events": mapped_events,
        }

        canonical = _canonical_json(bundle)
        payload_sha = hashlib.sha256(canonical).hexdigest()
        sig_bytes = self._private_key.sign(canonical)
        bundle["signature"] = {
            "algorithm": "Ed25519",
            "key_id": self.key_id,
            "payload_sha256": payload_sha,
            "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
            "public_key_pem": self.public_key_pem,
        }
        return bundle

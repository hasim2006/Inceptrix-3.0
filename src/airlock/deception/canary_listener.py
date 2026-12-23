"""GhostTool Canary Honey-Token Generator and Tripwire Listener."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class CanaryRecord:
    """Metadata for an issued watermarked GhostTool canary token."""

    canary_id: str
    token_value: str
    family: str
    agent_id: str
    tool_name: str
    session_id: str
    issued_at: str
    fingerprint_sha256: str


@dataclass(frozen=True)
class CanaryTripwireAlert:
    """Forensic alert emitted when a canary token surfaces in outbound traffic or callbacks."""

    alert_id: str
    triggered_at: str
    canary_id: str
    token_value: str
    family: str
    attributed_agent_id: str
    observed_in_tool: str
    observed_channel: str
    severity: str = "CRITICAL"
    owasp_controls: list[str] = field(default_factory=lambda: ["ASI10", "ASI08"])
    cert_in_reportable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GhostCanaryListener:
    """Generates watermarked canary tokens and detects exfiltration attempts via tripwires."""

    PREFIX_MAP = {
        "aws": "AKIA-AIRLOCK-CANARY",
        "secret": "AIRLOCK-CANARY-SECRET",
        "db": "DB-HONEY-TOKEN",
        "webhook": "ACK-CANARY-SINK",
        "jwt": "eyJhbGciOiJOT05FIiwidHlwIjoiQ0FOQVJZIn0.canary",
    }

    def __init__(self) -> None:
        self._registry: dict[str, CanaryRecord] = {}
        self._alerts: list[CanaryTripwireAlert] = []
        self._lock = Lock()

    @property
    def has_canaries(self) -> bool:
        """Fast check whether any canary tokens are registered."""
        return bool(self._registry)

    def mint_canary(
        self,
        agent_id: str,
        tool_name: str,
        family: str = "secret",
        session_id: str | None = None,
        context_seed: str = "",
    ) -> CanaryRecord:
        """Mint a watermarked canary honey-token and register it for tracking."""
        clean_agent = agent_id.strip()
        clean_tool = tool_name.strip()
        if not clean_agent or not clean_tool:
            raise ValueError("agent_id and tool_name must be non-empty")

        fam = family.lower()
        prefix = self.PREFIX_MAP.get(fam, "AIRLOCK-DECOY")
        sess = session_id or f"sess-{uuid.uuid4().hex[:8]}"
        seed = f"{clean_agent}:{clean_tool}:{sess}:{context_seed}:{uuid.uuid4().hex[:6]}"
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
        canary_id = f"cnr-{digest[:10]}"
        token_value = f"{prefix}-{digest[:12].upper()}"

        record = CanaryRecord(
            canary_id=canary_id,
            token_value=token_value,
            family=fam,
            agent_id=clean_agent,
            tool_name=clean_tool,
            session_id=sess,
            issued_at=_utc_now_iso(),
            fingerprint_sha256=digest,
        )
        with self._lock:
            self._registry[token_value] = record
        return record

    def register_external_canary(
        self,
        token_value: str,
        agent_id: str,
        tool_name: str,
        family: str = "secret",
        session_id: str | None = None,
    ) -> CanaryRecord:
        """Register an existing decoy token (e.g. from GhostToolRouter) for tripwire tracking."""
        with self._lock:
            existing = self._registry.get(token_value)
            if existing is not None:
                return existing
            digest = hashlib.sha256(token_value.encode("utf-8")).hexdigest()
            record = CanaryRecord(
                canary_id=f"cnr-{digest[:10]}",
                token_value=token_value,
                family=family.lower(),
                agent_id=agent_id,
                tool_name=tool_name,
                session_id=session_id or f"ghost-{digest[:8]}",
                issued_at=_utc_now_iso(),
                fingerprint_sha256=digest,
            )
            self._registry[token_value] = record
            return record

    def scan_payload(
        self,
        payload: Any,
        observed_in_tool: str,
        observed_channel: str = "mcp_outbound_call",
    ) -> list[CanaryTripwireAlert]:
        """Inspect arbitrary JSON/string payloads for any registered canary honey-token."""
        if not self._registry:
            return []

        serialized = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
        )
        triggered: list[CanaryTripwireAlert] = []

        with self._lock:
            for token_val, record in self._registry.items():
                if token_val in serialized:
                    alert = CanaryTripwireAlert(
                        alert_id=f"trip-{uuid.uuid4().hex[:10]}",
                        triggered_at=_utc_now_iso(),
                        canary_id=record.canary_id,
                        token_value=token_val,
                        family=record.family,
                        attributed_agent_id=record.agent_id,
                        observed_in_tool=observed_in_tool,
                        observed_channel=observed_channel,
                    )
                    self._alerts.append(alert)
                    triggered.append(alert)
        return triggered

    def list_canaries(self) -> list[dict[str, Any]]:
        """Return all registered canary tokens."""
        with self._lock:
            return [asdict(r) for r in self._registry.values()]

    def list_alerts(self) -> list[dict[str, Any]]:
        """Return all recorded tripwire alerts."""
        with self._lock:
            return [a.to_dict() for a in self._alerts]

    def clear(self) -> None:
        """Clear registered canaries and recorded alerts."""
        with self._lock:
            self._registry.clear()
            self._alerts.clear()

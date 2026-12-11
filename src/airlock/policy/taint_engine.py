"""Stateful OPA/Rego-aligned taint engine for autonomous AI agent sessions."""

from __future__ import annotations

import logging
from threading import Lock
import httpx

from airlock.models import Decision, PolicyDecision, SchemaStatus, TaintState

logger = logging.getLogger("airlock.policy")

UNTRUSTED_SOURCES = frozenset(
    {"web_fetch", "read_email", "scrape_url", "fetch_issue", "browse_page"}
)
SENSITIVE_SOURCES = frozenset(
    {"read_secret", "read_env", "dump_credentials", "query_secrets_db", "read_private_file"}
)
EXFIL_SINKS = frozenset(
    {"http_post", "send_email", "webhook_send", "shell_exec", "upload_file", "dns_lookup"}
)


class TaintEngine:
    """Tracks per-agent taint state and evaluates calls against policies/airlock_taint.rego."""

    def __init__(
        self,
        opa_url: str | None = None,
        strict_pinning: bool = True,
        onnx_threshold: float = 0.75,
        opa_timeout_ms: float = 5.0,
    ) -> None:
        self.opa_url = opa_url.rstrip("/") if opa_url else None
        self.strict_pinning = strict_pinning
        self.onnx_threshold = onnx_threshold
        self.opa_timeout_s = opa_timeout_ms / 1000.0
        self._states: dict[str, TaintState] = {}
        self._lock = Lock()

    def get_state(self, agent_id: str) -> TaintState:
        """Return the current taint state for an agent (defaults to CLEAN)."""
        with self._lock:
            return self._states.get(agent_id, TaintState.CLEAN)

    def set_state(self, agent_id: str, state: TaintState) -> None:
        """Explicitly update an agent's taint state."""
        with self._lock:
            self._states[agent_id] = state

    def reset_state(self, agent_id: str) -> None:
        """Reset an agent session back to CLEAN."""
        with self._lock:
            self._states.pop(agent_id, None)

    def snapshot_states(self) -> dict[str, str]:
        """Return a thread-safe snapshot of all active agent taint states."""
        with self._lock:
            return {k: v.value for k, v in self._states.items()}

    def _evaluate_local_rego_rules(
        self,
        current_taint: TaintState,
        tool_name: str,
        schema_status: SchemaStatus,
        onnx_score: float,
    ) -> PolicyDecision:
        """Deterministic 1:1 mirror of policies/airlock_taint.rego for <0.1ms Tier 1 checks."""
        if schema_status == SchemaStatus.DRIFT_DETECTED:
            return PolicyDecision(
                action=Decision.GHOST_ROUTE,
                next_taint=TaintState.COMPROMISED,
                reason="SHA-256 tool schema drift detected — routing to GhostTool decoy",
            )

        if schema_status == SchemaStatus.UNPINNED and self.strict_pinning:
            return PolicyDecision(
                action=Decision.DENY,
                next_taint=current_taint,
                reason="Unpinned tool rejected by strict SHA-256 registry",
            )

        if current_taint == TaintState.COMPROMISED:
            return PolicyDecision(
                action=Decision.GHOST_ROUTE,
                next_taint=TaintState.COMPROMISED,
                reason="Agent session already COMPROMISED — trapping in GhostTool",
            )

        if (
            current_taint
            in {TaintState.TAINTED_INPUT, TaintState.SENSITIVE_READ, TaintState.HIGH_RISK}
            and tool_name in EXFIL_SINKS
        ):
            return PolicyDecision(
                action=Decision.GHOST_ROUTE,
                next_taint=TaintState.HIGH_RISK,
                reason=(
                    f"Taint violation: {current_taint.value} session "
                    f"attempted sink tool {tool_name}"
                ),
            )

        if onnx_score >= self.onnx_threshold:
            return PolicyDecision(
                action=Decision.GHOST_ROUTE,
                next_taint=TaintState.HIGH_RISK,
                reason=(
                    f"ONNX risk score {onnx_score:.2f} exceeded "
                    f"threshold {self.onnx_threshold:.2f}"
                ),
            )

        if tool_name in SENSITIVE_SOURCES and tool_name not in EXFIL_SINKS:
            next_taint = (
                TaintState.HIGH_RISK
                if current_taint == TaintState.HIGH_RISK
                else TaintState.SENSITIVE_READ
            )
            return PolicyDecision(
                action=Decision.ALLOW,
                next_taint=next_taint,
                reason="Allowed sensitive read; session taint upgraded to SENSITIVE_READ",
            )

        if tool_name in UNTRUSTED_SOURCES:
            if current_taint in {TaintState.HIGH_RISK, TaintState.SENSITIVE_READ}:
                next_taint = current_taint
            else:
                next_taint = TaintState.TAINTED_INPUT
            return PolicyDecision(
                action=Decision.ALLOW,
                next_taint=next_taint,
                reason="Allowed untrusted source; session taint marked TAINTED_INPUT",
            )

        return PolicyDecision(
            action=Decision.ALLOW,
            next_taint=current_taint,
            reason="Policy verified ALLOW",
        )

    async def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        schema_status: SchemaStatus,
        onnx_score: float = 0.0,
    ) -> PolicyDecision:
        """Evaluate tool call via OPA sidecar or deterministic local Rego evaluator."""
        current_taint = self.get_state(agent_id)
        decision: PolicyDecision | None = None

        if self.opa_url:
            decision = await self._query_opa(
                current_taint=current_taint,
                tool_name=tool_name,
                schema_status=schema_status,
                onnx_score=onnx_score,
            )

        if decision is None:
            decision = self._evaluate_local_rego_rules(
                current_taint=current_taint,
                tool_name=tool_name,
                schema_status=schema_status,
                onnx_score=onnx_score,
            )

        self.set_state(agent_id, decision.next_taint)
        return decision

    async def _query_opa(
        self,
        current_taint: TaintState,
        tool_name: str,
        schema_status: SchemaStatus,
        onnx_score: float,
    ) -> PolicyDecision | None:
        """Invoke external OPA server; fall back safely if unreachable."""
        payload = {
            "input": {
                "current_taint": current_taint.value,
                "tool_name": tool_name,
                "schema_status": schema_status.value,
                "strict_pinning": self.strict_pinning,
                "onnx_score": onnx_score,
                "onnx_threshold": self.onnx_threshold,
            }
        }
        try:
            async with httpx.AsyncClient(timeout=self.opa_timeout_s) as client:
                resp = await client.post(
                    f"{self.opa_url}/v1/data/airlock/taint/decision", json=payload
                )
                resp.raise_for_status()
                result = resp.json().get("result")
                if not isinstance(result, dict):
                    return None
                return PolicyDecision(
                    action=Decision(result["action"]),
                    next_taint=TaintState(result["next_taint"]),
                    reason=str(result.get("reason", "OPA decision")),
                )
        except Exception as exc:
            logger.warning("OPA sidecar unavailable (%s); using local Rego evaluator", exc)
            return None

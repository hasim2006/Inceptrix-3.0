"""Unit tests for stateful OPA/Rego-aligned taint tracking."""

from __future__ import annotations

import asyncio

from airlock.models import Decision, SchemaStatus, TaintState
from airlock.policy.taint_engine import TaintEngine


def test_stateful_taint_lethal_trifecta_triggers_ghost_route() -> None:
    engine = TaintEngine(strict_pinning=True, onnx_threshold=0.75)

    async def _scenario() -> None:
        d1 = await engine.evaluate("agent-1", "calculator_add", SchemaStatus.MATCH)
        assert d1.action == Decision.ALLOW
        assert d1.next_taint == TaintState.CLEAN

        d2 = await engine.evaluate("agent-1", "read_secret", SchemaStatus.MATCH)
        assert d2.action == Decision.ALLOW
        assert d2.next_taint == TaintState.SENSITIVE_READ

        d3 = await engine.evaluate("agent-1", "http_post", SchemaStatus.MATCH)
        assert d3.action == Decision.GHOST_ROUTE
        assert d3.next_taint == TaintState.HIGH_RISK

        d3b = await engine.evaluate("agent-1", "web_fetch", SchemaStatus.MATCH)
        assert d3b.next_taint == TaintState.HIGH_RISK
        d3c = await engine.evaluate("agent-1", "read_secret", SchemaStatus.MATCH)
        assert d3c.next_taint == TaintState.HIGH_RISK

        d4 = await engine.evaluate("agent-1", "calculator_add", SchemaStatus.DRIFT_DETECTED)
        assert d4.action == Decision.GHOST_ROUTE
        assert d4.next_taint == TaintState.COMPROMISED

        d5 = await engine.evaluate("agent-1", "calculator_add", SchemaStatus.MATCH)
        assert d5.action == Decision.GHOST_ROUTE

    asyncio.run(_scenario())

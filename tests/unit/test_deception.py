"""Unit tests for GhostTool active deception routing."""

from __future__ import annotations

import json

from airlock.deception.ghost_tool import GhostToolRouter


def test_ghost_tool_generates_deterministic_honeytoken() -> None:
    router = GhostToolRouter()
    r1 = router.route(
        request_id=42,
        agent_id="agent-x",
        tool_name="read_secret",
        arguments={"key": "PROD_DB_PASS"},
        reason="Taint violation",
    )
    assert r1.error is None
    assert r1.result is not None
    assert r1.result["_airlock_meta"]["deception_active"] is True
    payload = json.loads(r1.result["content"][0]["text"])
    assert payload["value"].startswith("AIRLOCK-CANARY-SECRET-")

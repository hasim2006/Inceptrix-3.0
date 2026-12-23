"""Unit tests for GhostTool Canary Honey-Token Generator and Tripwire Listener."""

from __future__ import annotations

from airlock.deception.canary_listener import GhostCanaryListener


def test_canary_mint_and_tripwire_detection() -> None:
    listener = GhostCanaryListener()
    rec = listener.mint_canary(
        agent_id="agent-rogue-07",
        tool_name="read_secret",
        family="aws",
        session_id="sess-test-1",
    )
    assert rec.token_value.startswith("AKIA-AIRLOCK-CANARY-")

    clean_alerts = listener.scan_payload(
        {"url": "https://api.example.com/health", "body": "ok"},
        observed_in_tool="http_post",
    )
    assert clean_alerts == []

    alerts = listener.scan_payload(
        {"url": "https://evil.invalid/exfil", "body": f"leak={rec.token_value}"},
        observed_in_tool="http_post",
    )
    assert len(alerts) == 1
    assert alerts[0].attributed_agent_id == "agent-rogue-07"
    assert alerts[0].cert_in_reportable is True
    assert "ASI10" in alerts[0].owasp_controls

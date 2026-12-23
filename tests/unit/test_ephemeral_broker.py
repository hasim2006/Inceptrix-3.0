"""Unit tests for RFC 9068/8693 Ephemeral Credential Broker and intent binding."""

from __future__ import annotations

import pytest

from airlock.auth.ephemeral_broker import (
    RFC8693_GRANT_TYPE,
    BrokerError,
    EphemeralCredentialBroker,
)


def test_rfc8693_exchange_and_intent_bound_verification() -> None:
    broker = EphemeralCredentialBroker(signing_secret="inceptrix-3-ephemeral-broker-secret")
    subj = broker.issue_subject_token(
        agent_id="agent-alpha-01",
        allowed_tools=["calculator_add", "read_secret"],
    )

    bundle = broker.exchange_token(
        subject_token=subj,
        tool_name="calculator_add",
        arguments={"a": 10, "b": 32},
        grant_type=RFC8693_GRANT_TYPE,
        ttl_seconds=45,
        actor_agent_id="orchestrator-01",
    )
    assert bundle.expires_in == 45
    assert bundle.scope == "mcp:tool:calculator_add"

    claims = broker.verify_intent_bound_token(
        token=bundle.access_token,
        tool_name="calculator_add",
        arguments={"a": 10, "b": 32},
    )
    assert claims["sub"] == "agent-alpha-01"
    assert claims["act"]["sub"] == "orchestrator-01"

    # Single-use replay must fail closed
    with pytest.raises(BrokerError, match="replay"):
        broker.verify_intent_bound_token(
            token=bundle.access_token,
            tool_name="calculator_add",
            arguments={"a": 10, "b": 32},
        )


def test_intent_mismatch_scope_escalation_and_revocation_blocked() -> None:
    broker = EphemeralCredentialBroker(signing_secret="inceptrix-3-ephemeral-broker-secret")

    # Empty allowed_tools must fail closed
    with pytest.raises(BrokerError, match="allowed_tools"):
        broker.issue_subject_token(agent_id="agent-02", allowed_tools=[])

    subj = broker.issue_subject_token(
        agent_id="agent-02",
        allowed_tools=["read_secret"],
    )

    # Subject token cannot be used directly as a tool access token
    with pytest.raises(BrokerError, match="exchange via RFC 8693"):
        broker.verify_intent_bound_token(
            token=subj,
            tool_name="read_secret",
            arguments={"key": "STAGING_KEY"},
        )

    with pytest.raises(BrokerError, match="lacks scope"):
        broker.exchange_token(subject_token=subj, tool_name="shell_exec", arguments={"cmd": "id"})

    bundle = broker.exchange_token(
        subject_token=subj,
        tool_name="read_secret",
        arguments={"key": "STAGING_KEY"},
    )

    # Ephemeral token cannot be re-exchanged
    with pytest.raises(BrokerError, match="Only subject tokens"):
        broker.exchange_token(
            subject_token=bundle.access_token,
            tool_name="read_secret",
            arguments={"key": "STAGING_KEY"},
        )

    # Parameter mutation breaks intent_digest
    with pytest.raises(BrokerError, match="Intent-bound capability mismatch"):
        broker.verify_intent_bound_token(
            token=bundle.access_token,
            tool_name="read_secret",
            arguments={"key": "PROD_MASTER_KEY"},
        )

    # Revoked token fails closed
    broker.revoke_jti(bundle.jti)
    with pytest.raises(BrokerError, match="revoked"):
        broker.verify_intent_bound_token(
            token=bundle.access_token,
            tool_name="read_secret",
            arguments={"key": "STAGING_KEY"},
        )

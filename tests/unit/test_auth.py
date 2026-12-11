"""Unit tests for JWT capability verification and tool scope enforcement."""

from __future__ import annotations

import jwt
import pytest

from airlock.auth.identity_broker import AuthError, IdentityVerifier


def test_identity_verifier_enforces_token_and_tool_scope() -> None:
    secret = "super-secret-inceptrix-key-32bytes"
    verifier = IdentityVerifier(secret=secret, require_auth=True)

    with pytest.raises(AuthError):
        verifier.verify(None, tool_name="calculator_add")

    with pytest.raises(AuthError):
        verifier.verify("Bearer invalid.jwt.token", tool_name="calculator_add")

    token = jwt.encode(
        {"sub": "agent-99", "allowed_tools": ["calculator_add"], "scopes": ["tools:read"]},
        secret,
        algorithm="HS256",
    )
    claims = verifier.verify(f"Bearer {token}", tool_name="calculator_add")
    assert claims is not None
    assert claims.agent_id == "agent-99"

    with pytest.raises(AuthError):
        verifier.verify(f"Bearer {token}", tool_name="shell_exec")

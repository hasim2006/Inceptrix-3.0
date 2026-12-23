"""Unit tests for JWT capability verification and tool scope enforcement."""

from __future__ import annotations

import time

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

    exp = int(time.time()) + 300
    token = jwt.encode(
        {
            "sub": "agent-99",
            "allowed_tools": ["calculator_add"],
            "scopes": ["tools:read"],
            "exp": exp,
        },
        secret,
        algorithm="HS256",
    )
    claims = verifier.verify(f"Bearer {token}", tool_name="calculator_add")
    assert claims is not None
    assert claims.agent_id == "agent-99"

    with pytest.raises(AuthError):
        verifier.verify(f"Bearer {token}", tool_name="shell_exec")

    # Fail closed on empty allowed_tools and missing exp
    empty_scope_token = jwt.encode(
        {"sub": "agent-99", "allowed_tools": [], "exp": exp},
        secret,
        algorithm="HS256",
    )
    with pytest.raises(AuthError):
        verifier.verify(f"Bearer {empty_scope_token}", tool_name="calculator_add")

    no_exp_token = jwt.encode(
        {"sub": "agent-99", "allowed_tools": ["calculator_add"]},
        secret,
        algorithm="HS256",
    )
    with pytest.raises(AuthError):
        verifier.verify(f"Bearer {no_exp_token}", tool_name="calculator_add")

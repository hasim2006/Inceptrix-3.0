"""Identity Broker client/verifier for agent capability tokens (JWT HS256)."""

from __future__ import annotations

import jwt

from airlock.models import IdentityClaims


class AuthError(Exception):
    """Raised when agent identity token is missing, invalid, expired, or lacks tool scope."""


class IdentityVerifier:
    """Verifies signed agent capability tokens issued by the Airlock Identity Broker."""

    def __init__(self, secret: str | None = None, require_auth: bool = False) -> None:
        self.secret = secret
        self.require_auth = require_auth

    def verify(self, token: str | None, tool_name: str | None = None) -> IdentityClaims | None:
        """Validate JWT capability token and optional tool-level scope authorization."""
        if not self.require_auth and not token:
            return None

        if not token:
            raise AuthError("Missing agent capability token")

        if not self.secret:
            raise AuthError("Identity verifier secret is not configured")

        raw_token = token.removeprefix("Bearer ").strip()
        if not raw_token:
            raise AuthError("Missing agent capability token")

        try:
            payload = jwt.decode(
                raw_token,
                self.secret,
                algorithms=["HS256"],
                options={"require": ["exp", "sub"], "verify_aud": False},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("Capability token expired") from exc
        except jwt.PyJWTError as exc:
            raise AuthError("Invalid capability token") from exc

        agent_id = payload.get("sub") or payload.get("agent_id")
        if not agent_id:
            raise AuthError("Capability token missing 'sub' / 'agent_id'")

        allowed_tools = list(payload.get("allowed_tools", []))
        scopes = list(payload.get("scopes", []))

        if tool_name and tool_name not in allowed_tools and "*" not in allowed_tools:
            raise AuthError(f"Agent '{agent_id}' is not authorized to invoke tool '{tool_name}'")

        return IdentityClaims(
            agent_id=str(agent_id),
            allowed_tools=allowed_tools,
            scopes=scopes,
            expires_at=payload.get("exp"),
        )

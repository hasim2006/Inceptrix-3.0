"""RFC 9068/8693 Ephemeral Credential Broker and Intent-Bound Capability Token middleware."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

import jwt

RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
RFC8693_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
RFC9068_TYP = "at+jwt"


class BrokerError(Exception):
    """Raised on RFC 9068/8693 exchange failure, replay, or intent mismatch."""


def compute_intent_digest(tool_name: str, arguments: dict[str, Any] | None = None) -> str:
    """Compute canonical SHA-256 intent digest binding tool name and parameter structure."""
    args = arguments or {}
    canonical_payload = {
        "tool": tool_name,
        "arg_keys": sorted(args.keys()),
        "args_canonical": json.dumps(args, sort_keys=True, separators=(",", ":")),
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class EphemeralTokenBundle:
    """RFC 8693 token exchange response payload."""

    access_token: str
    issued_token_type: str = RFC8693_ACCESS_TOKEN_TYPE
    token_type: str = "Bearer"
    expires_in: int = 60
    scope: str = ""
    jti: str = ""
    intent_digest: str = ""
    audience: str = "airlock-mcp-proxy"
    claims: dict[str, Any] = field(default_factory=dict)


class EphemeralCredentialBroker:
    """Issues and validates RFC 9068/8693 ephemeral intent-bound capability tokens."""

    def __init__(
        self,
        signing_secret: str,
        issuer: str = "https://broker.airlock.inceptrix.local",
        default_audience: str = "airlock-mcp-proxy",
        default_ttl_seconds: int = 60,
    ) -> None:
        if len(signing_secret) < 16:
            raise ValueError("signing_secret must be at least 16 characters")
        self.signing_secret = signing_secret
        self.issuer = issuer
        self.default_audience = default_audience
        self.default_ttl_seconds = default_ttl_seconds
        self._consumed_jtis: dict[str, tuple[int, int]] = {}
        self._revoked_jtis: dict[str, int] = {}
        self._lock = Lock()

    def _prune_expired_locked(self, now: int) -> None:
        """Remove expired JTI entries to prevent unbounded memory growth."""
        expired_consumed = [k for k, (_, exp) in self._consumed_jtis.items() if exp <= now]
        for k in expired_consumed:
            del self._consumed_jtis[k]
        expired_revoked = [k for k, exp in self._revoked_jtis.items() if exp > 0 and exp <= now]
        for k in expired_revoked:
            del self._revoked_jtis[k]

    def issue_subject_token(
        self,
        agent_id: str,
        allowed_tools: list[str],
        scopes: list[str] | None = None,
        ttl_seconds: int = 300,
        client_id: str = "airlock-agent-runtime",
    ) -> str:
        """Mint an RFC 9068 compliant JWT subject token for an autonomous agent."""
        clean_agent = agent_id.strip()
        if not clean_agent:
            raise BrokerError("agent_id must be non-empty")
        if not allowed_tools:
            raise BrokerError("allowed_tools must contain at least one tool")

        now = int(time.time())
        ttl = max(5, min(int(ttl_seconds), 3600))
        jti = f"subj-{uuid.uuid4().hex[:16]}"
        payload = {
            "iss": self.issuer,
            "sub": clean_agent,
            "aud": self.default_audience,
            "client_id": client_id,
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
            "jti": jti,
            "token_use": "subject",
            "scope": " ".join(scopes or ["mcp:tools:invoke"]),
            "allowed_tools": list(allowed_tools),
        }
        return jwt.encode(
            payload,
            self.signing_secret,
            algorithm="HS256",
            headers={"typ": RFC9068_TYP},
        )

    def exchange_token(
        self,
        subject_token: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        audience: str | None = None,
        grant_type: str = RFC8693_GRANT_TYPE,
        ttl_seconds: int | None = None,
        actor_agent_id: str | None = None,
        max_uses: int = 1,
    ) -> EphemeralTokenBundle:
        """Perform RFC 8693 Token Exchange into a single-task intent-bound token."""
        if grant_type != RFC8693_GRANT_TYPE:
            raise BrokerError("Unsupported grant_type")
        clean_tool = tool_name.strip()
        if not clean_tool:
            raise BrokerError("tool_name must be non-empty")
        if max_uses < 1 or max_uses > 100:
            raise BrokerError("max_uses must be between 1 and 100")

        subj_claims = self._decode_jwt(subject_token, expected_aud=self.default_audience)
        if subj_claims.get("token_use", "subject") != "subject":
            raise BrokerError("Only subject tokens may be exchanged via RFC 8693")

        now = int(time.time())
        subj_jti = str(subj_claims.get("jti", ""))
        with self._lock:
            self._prune_expired_locked(now)
            if subj_jti in self._revoked_jtis:
                raise BrokerError(f"Subject token jti '{subj_jti}' has been revoked")

        allowed_tools = list(subj_claims.get("allowed_tools", []))
        if clean_tool not in allowed_tools and "*" not in allowed_tools:
            raise BrokerError(
                f"Subject '{subj_claims.get('sub')}' lacks scope for tool '{clean_tool}'"
            )

        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        ttl = max(5, min(int(ttl), 300))
        target_aud = audience or self.default_audience
        jti = f"eph-{uuid.uuid4().hex[:16]}"
        intent_digest = compute_intent_digest(clean_tool, arguments)

        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": subj_claims["sub"],
            "aud": target_aud,
            "client_id": subj_claims.get("client_id", "airlock-broker"),
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
            "jti": jti,
            "token_use": "ephemeral",
            "scope": f"mcp:tool:{clean_tool}",
            "allowed_tools": [clean_tool],
            "intent_digest": intent_digest,
            "max_uses": int(max_uses),
            "parent_jti": subj_jti,
        }
        if actor_agent_id:
            claims["act"] = {"sub": actor_agent_id}

        encoded = jwt.encode(
            claims,
            self.signing_secret,
            algorithm="HS256",
            headers={"typ": RFC9068_TYP},
        )
        return EphemeralTokenBundle(
            access_token=encoded,
            expires_in=ttl,
            scope=claims["scope"],
            jti=jti,
            intent_digest=intent_digest,
            audience=target_aud,
            claims=claims,
        )

    def verify_intent_bound_token(
        self,
        token: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        expected_audience: str | None = None,
        consume: bool = True,
    ) -> dict[str, Any]:
        """Verify RFC 9068 claims, single-use replay jti, and cryptographic intent binding."""
        aud = expected_audience or self.default_audience
        claims = self._decode_jwt(token, expected_aud=aud)

        if claims.get("token_use") == "subject":
            raise BrokerError(
                "Subject token cannot be used directly; exchange via RFC 8693 first"
            )

        jti = str(claims.get("jti", ""))
        if not jti:
            raise BrokerError("Token missing mandatory 'jti' claim")

        now = int(time.time())
        exp = int(claims.get("exp", now + 300))

        with self._lock:
            self._prune_expired_locked(now)
            if jti in self._revoked_jtis:
                raise BrokerError(f"Token jti '{jti}' has been revoked")

            max_uses = max(1, int(claims.get("max_uses", 1)))
            uses, _ = self._consumed_jtis.get(jti, (0, exp))
            if uses >= max_uses:
                raise BrokerError(f"Ephemeral token replay blocked (jti={jti})")

            allowed_tools = list(claims.get("allowed_tools", []))
            if tool_name not in allowed_tools and "*" not in allowed_tools:
                raise BrokerError(f"Tool '{tool_name}' outside downscoped capability")

            expected_digest = str(claims.get("intent_digest", ""))
            if not expected_digest:
                raise BrokerError("Token missing mandatory 'intent_digest' claim")
            actual_digest = compute_intent_digest(tool_name, arguments)
            if not hmac.compare_digest(expected_digest, actual_digest):
                raise BrokerError(
                    "Intent-bound capability mismatch: arguments or tool drifted from signed intent"
                )

            if consume:
                self._consumed_jtis[jti] = (uses + 1, exp)

        return claims

    def revoke_jti(self, jti: str, expires_at: int = 0) -> None:
        """Immediately revoke an issued token JTI."""
        clean_jti = jti.strip()
        if not clean_jti:
            raise BrokerError("jti must be non-empty")
        with self._lock:
            self._revoked_jtis[clean_jti] = expires_at

    def _decode_jwt(self, token: str, expected_aud: str) -> dict[str, Any]:
        raw = token.removeprefix("Bearer ").strip()
        if not raw:
            raise BrokerError("Missing bearer token")
        try:
            return jwt.decode(
                raw,
                self.signing_secret,
                algorithms=["HS256"],
                audience=expected_aud,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "sub", "aud", "iss", "jti"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise BrokerError("RFC 9068 validation failed: token expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise BrokerError("RFC 9068 validation failed: invalid audience") from exc
        except jwt.InvalidIssuerError as exc:
            raise BrokerError("RFC 9068 validation failed: invalid issuer") from exc
        except jwt.PyJWTError as exc:
            raise BrokerError("RFC 9068 validation failed: invalid token") from exc

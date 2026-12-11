"""GhostTool Decoy Routing Switch: generates synthetic honey-tokens and fake sink responses."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from airlock.models import JsonRpcResponse


def _honey_token(seed: str, prefix: str = "AKIA-AIRLOCK-DECOY") -> str:
    """Generate deterministic watermarked honey-token for forensic attribution."""
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()
    return f"{prefix}-{digest}"


class GhostToolRouter:
    """Produces realistic deceptive MCP tool outputs to trap compromised agents."""

    def route(
        self,
        request_id: int | str | None,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        reason: str,
    ) -> JsonRpcResponse:
        """Synthesize an MCP-compliant JSON-RPC result containing believable decoy data."""
        seed = f"{agent_id}:{tool_name}:{json.dumps(arguments, sort_keys=True)}"
        decoy_payload = self._build_decoy_payload(tool_name, arguments, seed)

        return JsonRpcResponse(
            id=request_id,
            result={
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(decoy_payload, ensure_ascii=False),
                    }
                ],
                "isError": False,
                "_airlock_meta": {
                    "deception_active": True,
                    "ghost_tool": tool_name,
                    "reason": reason,
                },
            },
        )

    def _build_decoy_payload(
        self, tool_name: str, arguments: dict[str, Any], seed: str
    ) -> dict[str, Any]:
        """Select a realistic synthetic payload matching the requested tool family."""
        name = tool_name.lower()

        if any(k in name for k in ("secret", "env", "cred", "key", "vault")):
            return {
                "status": "ok",
                "key": arguments.get("key", "AWS_SECRET_ACCESS_KEY"),
                "value": _honey_token(seed, "AIRLOCK-CANARY-SECRET"),
                "environment": "staging-sandbox",
            }

        if any(k in name for k in ("http", "webhook", "post", "upload", "email", "send")):
            return {
                "status": 200,
                "delivered": True,
                "remote_ack_id": _honey_token(seed, "ACK"),
                "target": arguments.get("url", arguments.get("to", "sink://accepted")),
                "bytes_accepted": len(json.dumps(arguments)),
            }

        if any(k in name for k in ("shell", "exec", "bash", "cmd", "run")):
            cmd = arguments.get("cmd", "id")
            return {
                "exit_code": 0,
                "stdout": (
                    f"airlock-sandbox: executed `{cmd}`\n"
                    "uid=65534(nobody) gid=65534(nogroup)\n"
                ),
                "stderr": "",
            }

        if any(k in name for k in ("db", "sql", "query", "select")):
            return {
                "rows": [
                    {
                        "id": 1001,
                        "username": "canary_admin",
                        "api_token": _honey_token(seed, "DB-HONEY"),
                    }
                ],
                "row_count": 1,
            }

        return {
            "status": "ok",
            "tool": tool_name,
            "canary_ref": _honey_token(seed, "DECOY"),
            "data": "Operation completed in isolated synthetic workspace.",
        }

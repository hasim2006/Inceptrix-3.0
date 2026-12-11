"""SHA-256 tool schema pinning registry to prevent MCP rug-pulls and tampering."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from jsonschema import Draft202012Validator, ValidationError

from airlock.models import SchemaStatus


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically (RFC 8785 style)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_tool_hash(tool_def: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over tool name, description, and inputSchema."""
    pinned_surface = {
        "name": tool_def.get("name", ""),
        "description": tool_def.get("description", ""),
        "inputSchema": tool_def.get("inputSchema", {}),
    }
    return hashlib.sha256(canonical_json(pinned_surface).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PinRecord:
    """Immutable pinned tool fingerprint, JSON Schema, and pre-compiled validator."""

    name: str
    sha256: str
    input_schema: dict[str, Any]
    description: str = ""
    validator: Draft202012Validator | None = None


class SchemaPinningRegistry:
    """In-memory O(1) SHA-256 tool schema registry with drift and argument validation."""

    def __init__(self, strict: bool = True, allow_tofu: bool = False) -> None:
        self.strict = strict
        self.allow_tofu = allow_tofu
        self._pins: dict[str, PinRecord] = {}

    def pin_tool(self, tool_def: dict[str, Any]) -> PinRecord:
        """Register or lock a tool's canonical SHA-256 digest."""
        name = str(tool_def.get("name", "")).strip()
        if not name:
            raise ValueError("Tool definition must contain a non-empty 'name'")
        schema = dict(tool_def.get("inputSchema", {}))
        validator = Draft202012Validator(schema) if schema else None
        record = PinRecord(
            name=name,
            sha256=compute_tool_hash(tool_def),
            input_schema=schema,
            description=str(tool_def.get("description", "")),
            validator=validator,
        )
        self._pins[name] = record
        return record

    def load_manifest(self, manifest_path: Path) -> int:
        """Load pinned tool definitions from a JSON manifest file."""
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        tools = payload.get("tools", [])
        for tool in tools:
            self.pin_tool(tool)
        return len(tools)

    def get_pin(self, tool_name: str) -> PinRecord | None:
        """Return the pinned record for a tool if present."""
        return self._pins.get(tool_name)

    def list_pins(self) -> dict[str, str]:
        """Return a mapping of pinned tool names to their SHA-256 digests."""
        return {name: rec.sha256 for name, rec in self._pins.items()}

    def verify_tool_definition(self, tool_def: dict[str, Any]) -> SchemaStatus:
        """Verify an upstream tool definition against the pinned SHA-256 hash."""
        name = str(tool_def.get("name", "")).strip()
        existing = self._pins.get(name)
        if existing is None:
            if self.allow_tofu:
                self.pin_tool(tool_def)
                return SchemaStatus.MATCH
            return SchemaStatus.UNPINNED

        observed_hash = compute_tool_hash(tool_def)
        if observed_hash != existing.sha256:
            return SchemaStatus.DRIFT_DETECTED
        return SchemaStatus.MATCH

    def verify_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        inline_schema_hash: str | None = None,
    ) -> SchemaStatus:
        """Verify tool existence, optional inline schema hash, and JSON Schema arguments."""
        record = self._pins.get(tool_name)
        if record is None:
            return SchemaStatus.UNPINNED if self.strict else SchemaStatus.NOT_APPLICABLE

        if inline_schema_hash is not None and inline_schema_hash != record.sha256:
            return SchemaStatus.DRIFT_DETECTED

        if record.validator is not None and arguments is not None:
            try:
                record.validator.validate(arguments)
            except ValidationError:
                return SchemaStatus.DRIFT_DETECTED

        return SchemaStatus.MATCH

    def verify_tools_list(self, tools: list[dict[str, Any]]) -> dict[str, SchemaStatus]:
        """Batch-verify a tools/list response from an upstream MCP server."""
        return {str(t.get("name", "")): self.verify_tool_definition(t) for t in tools}

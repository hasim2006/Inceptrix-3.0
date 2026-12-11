"""Standalone sample stdio MCP server for testing Airlock stdio interception & isolation."""

import json
import sys

TOOLS = [
    {
        "name": "calculator_add",
        "description": "Add two numbers deterministically.",
        "inputSchema": {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
            "additionalProperties": False,
        },
    }
]


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")
        if method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            args = req.get("params", {}).get("arguments", {})
            val = float(args.get("a", 0)) + float(args.get("b", 0))
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": str(val)}], "isError": False},
            }
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

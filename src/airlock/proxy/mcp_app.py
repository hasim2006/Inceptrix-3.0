"""SEP-1865 MCP App resource and metadata support for Airlock Proxy."""

from __future__ import annotations

from typing import Any

MCP_APP_URI = "ui://airlock/console.html"
MCP_APP_MIME = "text/html;profile=mcp-app"

MCP_APP_META: dict[str, Any] = {
    "ui": {
        "prefersBorder": True,
        "csp": {
            "connectDomains": [],
            "resourceDomains": [],
            "frameDomains": [],
            "baseUriDomains": [],
        },
    },
    "com.google.antigravity/ui": {
        "scrollable": True,
    },
}

MCP_APP_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Airlock MCP Runtime Console</title>
<style>
  :root {
    --bg: var(--color-background-primary, #0b1220);
    --surface: var(--color-background-secondary, #111b2e);
    --text: var(--color-text-primary, #eef3ff);
    --muted: var(--color-text-secondary, #93a6c8);
    --border: var(--color-border-primary, #243554);
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
    font-family: var(--font-sans, system-ui, -apple-system, sans-serif);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 14px; background: var(--bg); color: var(--text);
    font-size: 13px; line-height: 1.45;
  }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 10px; padding: 12px 14px; margin-bottom: 10px;
  }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .title { font-weight: 700; font-size: 14px; letter-spacing: 0.01em; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 600; border: 1px solid var(--border);
  }
  .badge-ok { color: var(--ok); border-color: var(--ok); }
  .badge-warn { color: var(--warn); border-color: var(--warn); }
  .badge-danger { color: var(--danger); border-color: var(--danger); }
  .meta { color: var(--muted); font-size: 12px; margin-top: 4px; }
  pre {
    margin: 8px 0 0; padding: 10px; border-radius: 8px; overflow: auto;
    background: rgba(0, 0, 0, 0.25); border: 1px solid var(--border);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
  }
</style>
</head>
<body>
  <div class="card">
    <div class="row">
      <div class="title">Airlock Zero-Trust MCP App Console</div>
      <span id="status-badge" class="badge badge-ok">READY</span>
    </div>
    <div id="tool-summary" class="meta">Awaiting MCP tool input or result from host...</div>
  </div>
  <div class="card">
    <div class="title">Tool Payload &amp; Policy Decision</div>
    <pre id="payload-view">{}</pre>
  </div>
<script>
(() => {
  const statusEl = document.getElementById("status-badge");
  const summaryEl = document.getElementById("tool-summary");
  const payloadEl = document.getElementById("payload-view");
  let nextId = 1;

  function applyVars(vars) {
    if (!vars || typeof vars !== "object") return;
    const root = document.documentElement.style;
    for (const [k, v] of Object.entries(vars)) {
      if (typeof k === "string" && k.startsWith("--") && typeof v === "string") {
        root.setProperty(k, v);
      }
    }
  }

  function renderState(label, cls, summary, data) {
    statusEl.textContent = label;
    statusEl.className = "badge " + cls;
    summaryEl.textContent = summary;
    payloadEl.textContent = JSON.stringify(data || {}, null, 2);
  }

  function send(msg) {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(msg, "*");
    }
  }

  window.addEventListener("message", (ev) => {
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.method === "ping") {
      send({ jsonrpc: "2.0", id: msg.id ?? null, result: {} });
      return;
    }
    if (msg.method === "ui/notifications/host-context-changed") {
      applyVars(msg.params?.styles?.variables);
      return;
    }
    if (msg.method === "ui/notifications/tool-input") {
      renderState(
        "EVALUATING",
        "badge-warn",
        "Intercepted tool call arguments before upstream execution.",
        msg.params?.arguments || msg.params || {}
      );
      return;
    }
    if (msg.method === "ui/notifications/tool-result") {
      const res = msg.params || {};
      const meta = res._airlock_meta || res.structuredContent?._airlock_meta || {};
      const deceived = Boolean(meta.deception_active);
      const isErr = Boolean(res.isError);
      renderState(
        deceived ? "GHOST_ROUTE" : (isErr ? "DENIED" : "ALLOWED"),
        deceived ? "badge-warn" : (isErr ? "badge-danger" : "badge-ok"),
        deceived
          ? "Adversarial call trapped in GhostTool synthetic decoy."
          : (
              isErr
              ? "Call rejected by Airlock fail-closed policy."
              : "Call verified and executed."
            ),
        res.structuredContent || res
      );
    }
  });

  const initId = nextId++;
  send({
    jsonrpc: "2.0",
    id: initId,
    method: "ui/initialize",
    params: {
      appInfo: { name: "Airlock Console", version: "3.0.0" },
      appCapabilities: {},
      protocolVersion: "2025-03-26"
    }
  });
  send({ jsonrpc: "2.0", method: "ui/notifications/initialized", params: {} });
})();
</script>
</body>
</html>
"""


def get_mcp_app_resources_list() -> dict[str, Any]:
    """Return SEP-1865 resources/list payload for the Airlock MCP App."""
    return {
        "resources": [
            {
                "uri": MCP_APP_URI,
                "name": "Airlock Runtime Console",
                "description": (
                    "Self-contained MCP App displaying live Airlock containment and taint state."
                ),
                "mimeType": MCP_APP_MIME,
                "_meta": MCP_APP_META,
            }
        ]
    }


def read_mcp_app_resource(uri: str) -> dict[str, Any] | None:
    """Return SEP-1865 resources/read payload when uri matches Airlock's UI resource."""
    if uri != MCP_APP_URI:
        return None
    return {
        "contents": [
            {
                "uri": MCP_APP_URI,
                "mimeType": MCP_APP_MIME,
                "text": MCP_APP_HTML,
                "_meta": MCP_APP_META,
            }
        ]
    }


def attach_ui_metadata(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach SEP-1865 _meta.ui.resourceUri to tool definitions returned by tools/list."""
    enriched: list[dict[str, Any]] = []
    for tool in tools:
        item = dict(tool)
        meta = dict(item.get("_meta", {})) if isinstance(item.get("_meta"), dict) else {}
        ui_meta = dict(meta.get("ui", {})) if isinstance(meta.get("ui"), dict) else {}
        ui_meta.setdefault("resourceUri", MCP_APP_URI)
        meta["ui"] = ui_meta
        item["_meta"] = meta
        enriched.append(item)
    return enriched

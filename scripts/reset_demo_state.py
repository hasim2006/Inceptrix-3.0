"""One-command demo state reset for Airlock proxy, telemetry logs, and victim stack.

Usage:
    python scripts/reset_demo_state.py
    python scripts/reset_demo_state.py --proxy-url http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
DEMO_AGENTS = (
    "agent-default",
    "agent-alpha-01",
    "agent-ops-09",
    "agent-trifecta",
    "agent-rugpull",
    "agent-vector-a",
    "agent-vector-b",
    "agent-vector-c",
)


def reset_local_files() -> dict[str, object]:
    removed_logs: list[str] = []
    logs_dir = ROOT / "logs"
    if logs_dir.exists():
        for p in sorted(logs_dir.glob("*.jsonl")):
            try:
                p.unlink()
                removed_logs.append(p.name)
            except OSError:
                pass

    victim_dir = ROOT / "examples" / "victim_stack"
    env_example = victim_dir / ".env.example"
    env_file = victim_dir / ".env"
    env_restored = False
    if env_example.exists():
        shutil.copyfile(env_example, env_file)
        env_restored = True

    return {"removed_logs": removed_logs, "victim_env_restored": env_restored}


def reset_live_proxy(proxy_url: str, admin_token: str | None = None) -> dict[str, object]:
    base = proxy_url.rstrip("/")
    headers: dict[str, str] = {}
    if admin_token:
        headers["X-Airlock-Admin"] = admin_token

    try:
        with httpx.Client(timeout=2.0) as client:
            health = client.get(f"{base}/healthz")
            if health.status_code != 200:
                return {"proxy_reachable": False, "detail": f"HTTP {health.status_code}"}

            tel_resp = client.post(f"{base}/api/telemetry/reset", json={}, headers=headers)
            agents_reset: list[str] = []
            for agent_id in DEMO_AGENTS:
                r = client.post(
                    f"{base}/api/rego/reset",
                    json={"agent_id": agent_id},
                    headers=headers,
                )
                if r.status_code == 200:
                    agents_reset.append(agent_id)
            return {
                "proxy_reachable": True,
                "telemetry_reset_status": tel_resp.status_code,
                "agents_reset": len(agents_reset),
            }
    except Exception:
        return {"proxy_reachable": False, "detail": "Proxy not running (local files reset only)"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Reset Airlock demo state cleanly.")
    parser.add_argument(
        "--proxy-url",
        default=os.getenv("AIRLOCK_API_URL", "http://127.0.0.1:8080"),
        help="Running Airlock proxy URL (optional)",
    )
    parser.add_argument(
        "--admin-token",
        default=os.getenv("AIRLOCK_ADMIN_TOKEN"),
        help="Optional admin token if AIRLOCK_ADMIN_TOKEN is enabled",
    )
    args = parser.parse_args()

    file_res = reset_local_files()
    proxy_res = reset_live_proxy(args.proxy_url, args.admin_token)

    print("=== AIRLOCK DEMO STATE RESET ===")
    print(f"Logs cleared: {len(file_res['removed_logs'])} file(s)")
    print(f"Victim stack .env restored: {file_res['victim_env_restored']}")
    if proxy_res["proxy_reachable"]:
        print(
            f"Live proxy ({args.proxy_url}): telemetry reset HTTP "
            f"{proxy_res['telemetry_reset_status']}, {proxy_res['agents_reset']} agent(s) -> CLEAN"
        )
    else:
        print(f"Live proxy ({args.proxy_url}): {proxy_res['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

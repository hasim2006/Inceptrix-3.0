#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "Error: Python 3 is required to run the Airlock backend." >&2
  exit 1
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js is required to run the Airlock web console." >&2
  exit 1
fi

export PYTHONPATH="$SCRIPT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
export AIRLOCK_API_URL="${AIRLOCK_API_URL:-http://127.0.0.1:8080}"

cd "$SCRIPT_DIR"
"$PYTHON_BIN" -m airlock serve --host 127.0.0.1 --port 8080 &
BACKEND_PID=$!

cleanup() {
  kill "$BACKEND_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

"$PYTHON_BIN" -c '
import time, urllib.request
for _ in range(30):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/healthz", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.5)
'

(
  sleep 1
  (open "http://127.0.0.1:4173" || xdg-open "http://127.0.0.1:4173") >/dev/null 2>&1 || true
) &

node "$SCRIPT_DIR/web/server.mjs"

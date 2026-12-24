#!/usr/bin/env sh
set -eu

mkdir -p /app/logs

python -m airlock serve --host 127.0.0.1 --port 8080 &
BACKEND_PID=$!

cleanup() {
  kill "$BACKEND_PID" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

# Wait until FastAPI backend is ready before opening public web proxy
python - <<'PY'
import time
import urllib.request

url = "http://127.0.0.1:8080/healthz"
for _ in range(60):
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            if resp.status == 200:
                break
    except Exception:
        time.sleep(0.5)
else:
    raise SystemExit("Airlock backend failed to become healthy on 127.0.0.1:8080")
PY

exec node /app/web/server.mjs

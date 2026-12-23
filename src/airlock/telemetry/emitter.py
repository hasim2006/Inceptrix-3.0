"""Sub-millisecond non-blocking JSON telemetry emitter for live dashboard & JSONL sink."""

from __future__ import annotations

import asyncio
from collections import deque
from pathlib import Path
from typing import Any
import orjson

from airlock.models import TelemetryEvent


class TelemetryEmitter:
    """Lock-light ring-buffer telemetry hub broadcasting to WS/SSE subscribers and JSONL."""

    def __init__(self, log_path: Path | None = None, max_buffer: int = 1000) -> None:
        self.log_path = log_path
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._buffer: deque[dict[str, Any]] = deque(maxlen=max_buffer)
        self._subscribers: set[asyncio.Queue[bytes]] = set()
        self._log_file = (
            open(self.log_path, "ab", buffering=8192) if self.log_path is not None else None
        )

    def close(self) -> None:
        if self._log_file is not None and not self._log_file.closed:
            self._log_file.flush()
            self._log_file.close()

    def emit(self, event: TelemetryEvent) -> dict[str, Any]:
        """Serialize and broadcast a TelemetryEvent with minimal latency (<0.05ms)."""
        payload = event.model_dump(mode="json")
        self._buffer.append(payload)

        encoded = orjson.dumps(payload)
        if self._log_file is not None:
            self._log_file.write(encoded + b"\n")

        for queue in list(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(encoded)
            except asyncio.QueueFull:
                pass

        return payload

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return the most recent telemetry events (newest last)."""
        if limit <= 0:
            return []
        return list(self._buffer)[-limit:]

    def clear(self) -> None:
        """Clear the in-memory recent telemetry ring buffer."""
        self._buffer.clear()

    def subscribe(self, maxsize: int = 256) -> asyncio.Queue[bytes]:
        """Register a live WS/SSE consumer queue."""
        q: asyncio.Queue[bytes] = asyncio.Queue(maxsize=maxsize)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[bytes]) -> None:
        """Unregister a consumer queue."""
        self._subscribers.discard(q)

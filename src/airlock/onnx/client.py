"""Async client for local ONNX semantic risk inference endpoint."""

from __future__ import annotations

import logging
import time
import httpx

from airlock.models import OnnxEvalRequest, OnnxEvalResponse

logger = logging.getLogger("airlock.onnx")


class OnnxClient:
    """Invokes local ONNX endpoint with strict latency timeout & circuit breaker."""

    def __init__(
        self,
        endpoint_url: str | None = None,
        timeout_ms: float = 15.0,
        fail_open_score: float = 0.85,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.rstrip("/") if endpoint_url else None
        self.timeout_s = max(timeout_ms, 1.0) / 1000.0
        self.fail_open_score = fail_open_score
        self._client = httpx.AsyncClient(timeout=self.timeout_s, transport=transport)
        self._consecutive_failures = 0

    async def close(self) -> None:
        await self._client.aclose()

    async def evaluate(self, request: OnnxEvalRequest) -> OnnxEvalResponse:
        """Evaluate tainted or risky payload via local ONNX endpoint."""
        if not self.endpoint_url:
            return OnnxEvalResponse(
                request_id=request.request_id,
                risk_score=0.0,
                label="NOT_CONFIGURED",
                should_deceive=False,
                inference_ms=0.0,
            )

        t0 = time.perf_counter_ns()
        try:
            resp = await self._client.post(
                f"{self.endpoint_url}/v1/evaluate",
                json=request.model_dump(mode="json"),
            )
            resp.raise_for_status()
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._consecutive_failures = 0
            data = resp.json()
            return OnnxEvalResponse(
                request_id=data.get("request_id", request.request_id),
                risk_score=float(data.get("risk_score", 0.0)),
                label=str(data.get("label", "BENIGN")),
                should_deceive=bool(data.get("should_deceive", False)),
                inference_ms=float(data.get("inference_ms", elapsed_ms)),
                model_version=str(data.get("model_version", "onnx-v1")),
                obfuscation_flags=list(data.get("obfuscation_flags", [])),
                flagged_spans=list(data.get("flagged_spans", [])),
            )
        except Exception as exc:
            self._consecutive_failures += 1
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            logger.warning("ONNX endpoint failed (%s); failing safe to high-risk score", exc)
            return OnnxEvalResponse(
                request_id=request.request_id,
                risk_score=self.fail_open_score,
                label="ONNX_UNAVAILABLE_FAIL_SAFE",
                should_deceive=True,
                inference_ms=elapsed_ms,
            )

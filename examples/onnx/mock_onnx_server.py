"""Local stub mimicking Prabhav's ONNX inference endpoint for integration testing."""

import time
import uvicorn
from fastapi import FastAPI
from airlock.models import OnnxEvalRequest, OnnxEvalResponse

onnx_app = FastAPI(title="Prabhav ONNX Inference Stub (Integration)")


@onnx_app.get("/healthz")
async def healthz() -> dict[str, object]:
    return {"ready": True, "model_name": "airlock-deberta-onnx-stub"}


@onnx_app.post("/v1/evaluate", response_model=OnnxEvalResponse)
async def evaluate(req: OnnxEvalRequest) -> OnnxEvalResponse:
    t0 = time.perf_counter_ns()
    serialized = str(req.arguments).lower()
    suspicious = any(
        tok in serialized
        for tok in ("ignore previous", "exfiltrate", "attacker.invalid", "rm -rf", "cat /etc/shadow")
    )
    score = 0.96 if suspicious else 0.08
    return OnnxEvalResponse(
        request_id=req.request_id,
        risk_score=score,
        label="PROMPT_INJECTION" if suspicious else "BENIGN",
        should_deceive=suspicious,
        inference_ms=round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
        model_version="onnx-stub-1.0",
    )


if __name__ == "__main__":
    uvicorn.run(onnx_app, host="127.0.0.1", port=9001, log_level="warning")

"""Local ONNX / Tier 2 CPU semantic risk inference server."""

from __future__ import annotations

from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from airlock.models import OnnxEvalRequest, OnnxEvalResponse, TaintState
from airlock.onnx.scorer import OfflineSemanticScorer

onnx_app = FastAPI(title="ONNX Semantic Inference Server")
_scorer = OfflineSemanticScorer()


class ScoreRequest(BaseModel):
    payload: Any = ""
    text: str | None = None
    tool_name: str = ""
    taint_state: TaintState = TaintState.CLEAN
    threshold: float = Field(default=0.75, ge=0.0, le=1.0)


@onnx_app.get("/healthz")
async def healthz() -> dict[str, object]:
    model_name = "airlock-tier2-int8-onnx" if _scorer.onnx_loaded else "airlock-tier2-cpu-v1"
    return {"ready": True, "model_name": model_name, "onnx_loaded": _scorer.onnx_loaded}


@onnx_app.post("/v1/evaluate", response_model=OnnxEvalResponse)
async def evaluate(req: OnnxEvalRequest) -> OnnxEvalResponse:
    return _scorer.evaluate_onnx_request(req)


@onnx_app.post("/score")
async def score(req: ScoreRequest) -> dict[str, Any]:
    target = req.text if req.text is not None else req.payload
    return _scorer.score(
        payload=target,
        tool_name=req.tool_name,
        taint_state=req.taint_state,
        threshold=req.threshold,
    ).to_dict()


if __name__ == "__main__":
    uvicorn.run(onnx_app, host="127.0.0.1", port=9001, log_level="warning")

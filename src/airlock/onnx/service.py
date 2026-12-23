"""Standalone offline CPU Tier 2 ONNX semantic scoring HTTP service."""

from __future__ import annotations

import argparse
import os
import time
from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from airlock.models import OnnxEvalRequest, OnnxEvalResponse, TaintState
from airlock.onnx.scorer import OfflineSemanticScorer


class ScoreRequest(BaseModel):
    """Input contract for standalone POST /score requests."""

    payload: Any = ""
    text: str | None = Field(default=None, max_length=65536)
    tool_name: str = Field(default="", max_length=128)
    taint_state: TaintState = TaintState.CLEAN
    threshold: float = Field(default=0.75, ge=0.0, le=1.0)


def create_onnx_app(scorer: OfflineSemanticScorer | None = None) -> FastAPI:
    """Create the standalone offline Tier 2 semantic scoring FastAPI app."""
    active_scorer = scorer or OfflineSemanticScorer()
    started_at = time.monotonic()
    stats = {"requests_scored": 0}

    app = FastAPI(title="Airlock Tier 2 Standalone ONNX Scorer")
    app.state.scorer = active_scorer

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        model_path = active_scorer.onnx_model_path
        model_size_kb = (
            round(model_path.stat().st_size / 1024.0, 2)
            if model_path is not None and model_path.exists()
            else 0.0
        )
        model_name = (
            "airlock-tier2-int8-onnx" if active_scorer.onnx_loaded else "airlock-tier2-cpu-v1"
        )
        return {
            "status": "ok",
            "ready": True,
            "model_name": model_name,
            "onnx_loaded": active_scorer.onnx_loaded,
            "model_size_kb": model_size_kb,
            "uptime_s": round(time.monotonic() - started_at, 2),
            "requests_scored": stats["requests_scored"],
        }

    @app.post("/v1/evaluate", response_model=OnnxEvalResponse)
    async def evaluate(req: OnnxEvalRequest) -> OnnxEvalResponse:
        stats["requests_scored"] += 1
        return active_scorer.evaluate_onnx_request(req)

    @app.post("/score")
    async def score(req: ScoreRequest) -> dict[str, Any]:
        stats["requests_scored"] += 1
        target = req.text if req.text is not None else req.payload
        return active_scorer.score(
            payload=target,
            tool_name=req.tool_name,
            taint_state=req.taint_state,
            threshold=req.threshold,
        ).to_dict()

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run standalone offline Tier 2 ONNX scorer.")
    parser.add_argument(
        "--host", default=os.getenv("AIRLOCK_ONNX_HOST", "127.0.0.1"), help="Bind host"
    )
    parser.add_argument(
        "--port", type=int, default=int(os.getenv("AIRLOCK_ONNX_PORT", "9001")), help="Bind port"
    )
    args = parser.parse_args()
    uvicorn.run(create_onnx_app(), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()

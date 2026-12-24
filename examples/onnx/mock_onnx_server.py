"""Local ONNX / Tier 2 CPU semantic risk inference server (thin wrapper around airlock.onnx.service)."""

from __future__ import annotations

import uvicorn

from airlock.onnx.service import ScoreRequest, create_onnx_app

onnx_app = create_onnx_app()

__all__ = ["ScoreRequest", "create_onnx_app", "onnx_app"]

if __name__ == "__main__":
    uvicorn.run(onnx_app, host="127.0.0.1", port=9001, log_level="warning")

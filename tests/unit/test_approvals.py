"""Unit and API tests for HITL Step-Up Approvals workflow."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from airlock.config import AirlockConfig
from airlock.policy.approvals import ApprovalManager, ApprovalStatus
from airlock.proxy.tier1_proxy import create_app

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "manifests" / "pin_manifest.json"


def test_approval_manager_lifecycle_single_use_and_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1_700_000_000]
    monkeypatch.setattr("airlock.policy.approvals.time.time", lambda: now[0])

    mgr = ApprovalManager(default_ttl_seconds=60)
    rec = mgr.request_approval(
        agent_id="agent-alpha",
        tool_name="http_post",
        arguments={"url": "https://api.partner.invalid/hook"},
        reason="High-blast-radius outbound request",
        risk_score=0.68,
    )
    assert rec.status == ApprovalStatus.PENDING
    assert len(mgr.list_pending()) == 1

    approved = mgr.decide(rec.approval_id, approved=True, decided_by="ciso-demo", note="Verified")
    assert approved.status == ApprovalStatus.APPROVED
    assert len(mgr.list_pending()) == 0

    # Wrong agent/tool or tampered arguments cannot consume
    valid_args = {"url": "https://api.partner.invalid/hook"}
    assert mgr.consume_approved(rec.approval_id, "other-agent", "http_post", valid_args) is False
    assert mgr.consume_approved(rec.approval_id, "agent-alpha", "shell_exec", valid_args) is False
    assert (
        mgr.consume_approved(
            rec.approval_id, "agent-alpha", "http_post", {"url": "https://evil.invalid"}
        )
        is False
    )
    # Correct agent+tool+arguments consumes once, replay fails
    assert mgr.consume_approved(rec.approval_id, "agent-alpha", "http_post", valid_args) is True
    assert mgr.consume_approved(rec.approval_id, "agent-alpha", "http_post", valid_args) is False

    # Already finalized cannot be re-decided
    with pytest.raises(ValueError):
        mgr.decide(rec.approval_id, approved=False)

    # Unknown approval raises KeyError
    with pytest.raises(KeyError):
        mgr.decide("apr-doesnotexist", approved=True)

    # Expiry check
    rec2 = mgr.request_approval(agent_id="agent-beta", tool_name="shell_exec", ttl_seconds=15)
    now[0] += 20
    expired = mgr.get(rec2.approval_id)
    assert expired is not None
    assert expired.status == ApprovalStatus.EXPIRED
    with pytest.raises(ValueError):
        mgr.decide(rec2.approval_id, approved=True)


def test_approvals_http_endpoints_and_admin_auth(tmp_path: Path) -> None:
    admin_secret = "unit-admin-secret-token-32b!"
    cfg = AirlockConfig(
        pin_manifest_path=MANIFEST,
        telemetry_log_path=tmp_path / "telemetry.jsonl",
        admin_token=admin_secret,
        require_auth=True,
    )
    client = TestClient(create_app(config=cfg))

    created = client.post(
        "/api/approvals/request",
        json={
            "agent_id": "agent-ops",
            "tool_name": "webhook_send",
            "arguments": {"url": "https://hooks.slack.invalid/T00/B00"},
            "reason": "Step-up check",
            "risk_score": 0.62,
        },
    )
    assert created.status_code == 200
    approval_id = created.json()["approval_id"]

    pending = client.get("/api/approvals/pending")
    assert pending.status_code == 200
    assert any(item["approval_id"] == approval_id for item in pending.json()["pending"])

    # Unauthenticated decide -> 401
    unauth = client.post(
        f"/api/approvals/{approval_id}/decide",
        json={"approved": True},
    )
    assert unauth.status_code == 401

    # Wrong token -> 403
    wrong = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers={"Authorization": "Bearer wrong-token"},
        json={"approved": True},
    )
    assert wrong.status_code == 403

    # Valid admin token -> 200
    ok = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers={"Authorization": f"Bearer {admin_secret}"},
        json={"approved": False, "decided_by": "sec-ops", "note": "Denied in review"},
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "DENIED"

    # Re-decide -> 409 Conflict
    dup = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers={"Authorization": f"Bearer {admin_secret}"},
        json={"approved": True},
    )
    assert dup.status_code == 409

    # Missing ID -> 404
    missing = client.post(
        "/api/approvals/apr-missing000/decide",
        headers={"Authorization": f"Bearer {admin_secret}"},
        json={"approved": True},
    )
    assert missing.status_code == 404

"""Human-in-the-Loop (HITL) Step-Up Approval workflow manager."""

from __future__ import annotations

import hmac
import time
import uuid
from datetime import datetime, timezone
from enum import Enum
from threading import Lock
from typing import Any

from pydantic import BaseModel, Field

from airlock.auth.ephemeral_broker import compute_intent_digest


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class ApprovalRecord(BaseModel):
    """Step-up HITL approval ticket for high-blast-radius agent actions."""

    approval_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str
    risk_score: float = 0.0
    intent_digest: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: str = Field(default_factory=_utc_now_iso)
    expires_at_unix: int
    decided_at: str | None = None
    decided_by: str | None = None
    decision_note: str = ""
    consumed: bool = False


class ApprovalManager:
    """Thread-safe queue for HITL step-up approvals with TTL expiry."""

    def __init__(self, default_ttl_seconds: int = 300) -> None:
        self.default_ttl_seconds = max(10, default_ttl_seconds)
        self._records: dict[str, ApprovalRecord] = {}
        self._lock = Lock()

    def _expire_stale_locked(self, now: int) -> None:
        for aid, rec in list(self._records.items()):
            if rec.status == ApprovalStatus.PENDING and now >= rec.expires_at_unix:
                self._records[aid] = rec.model_copy(
                    update={"status": ApprovalStatus.EXPIRED, "decided_at": _utc_now_iso()}
                )

    def request_approval(
        self,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        reason: str = "High-risk action requires operator step-up approval",
        risk_score: float = 0.0,
        ttl_seconds: int | None = None,
    ) -> ApprovalRecord:
        """Create a new pending HITL step-up approval request."""
        now = int(time.time())
        ttl = max(10, min(int(ttl_seconds or self.default_ttl_seconds), 3600))
        rec = ApprovalRecord(
            approval_id=f"apr-{uuid.uuid4().hex[:10]}",
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=dict(arguments or {}),
            reason=reason,
            risk_score=float(risk_score),
            intent_digest=compute_intent_digest(tool_name, arguments),
            status=ApprovalStatus.PENDING,
            expires_at_unix=now + ttl,
        )
        with self._lock:
            self._expire_stale_locked(now)
            self._records[rec.approval_id] = rec
        return rec

    def get(self, approval_id: str) -> ApprovalRecord | None:
        now = int(time.time())
        with self._lock:
            self._expire_stale_locked(now)
            return self._records.get(approval_id)

    def list_pending(self) -> list[ApprovalRecord]:
        now = int(time.time())
        with self._lock:
            self._expire_stale_locked(now)
            return [r for r in self._records.values() if r.status == ApprovalStatus.PENDING]

    def list_all(self) -> list[ApprovalRecord]:
        now = int(time.time())
        with self._lock:
            self._expire_stale_locked(now)
            return list(self._records.values())

    def decide(
        self,
        approval_id: str,
        approved: bool,
        decided_by: str = "security-operator",
        note: str = "",
    ) -> ApprovalRecord:
        """Approve or deny a pending HITL ticket."""
        now = int(time.time())
        with self._lock:
            self._expire_stale_locked(now)
            rec = self._records.get(approval_id)
            if rec is None:
                raise KeyError(f"Approval '{approval_id}' not found")
            if rec.status != ApprovalStatus.PENDING:
                raise ValueError(f"Approval '{approval_id}' already finalized ({rec.status.value})")
            updated = rec.model_copy(
                update={
                    "status": ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED,
                    "decided_at": _utc_now_iso(),
                    "decided_by": decided_by,
                    "decision_note": note,
                }
            )
            self._records[approval_id] = updated
            return updated

    def consume_approved(
        self,
        approval_id: str,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> bool:
        """Consume a single-use APPROVED ticket matching agent, tool, and arguments."""
        now = int(time.time())
        actual_digest = compute_intent_digest(tool_name, arguments)
        with self._lock:
            self._expire_stale_locked(now)
            rec = self._records.get(approval_id)
            if rec is None or rec.status != ApprovalStatus.APPROVED or rec.consumed:
                return False
            if rec.agent_id != agent_id or rec.tool_name != tool_name:
                return False
            if not hmac.compare_digest(rec.intent_digest, actual_digest):
                return False
            self._records[approval_id] = rec.model_copy(update={"consumed": True})
            return True

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

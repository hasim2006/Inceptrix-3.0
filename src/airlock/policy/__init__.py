"""OPA/Rego stateful taint tracking and HITL step-up approvals package."""

from airlock.policy.approvals import ApprovalManager, ApprovalRecord, ApprovalStatus
from airlock.policy.taint_engine import TaintEngine

__all__ = ["ApprovalManager", "ApprovalRecord", "ApprovalStatus", "TaintEngine"]

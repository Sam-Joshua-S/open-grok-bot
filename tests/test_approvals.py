"""Tests for SQLite approval queue: lifecycle, SoD, TTL expiry, and idempotency."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from open_grok_bot.security.approvals import ApprovalError, ApprovalStore


def test_approval_lifecycle_sod_and_idempotency(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.db", default_ttl_seconds=60)
    req = store.create_request(
        tenant="acme",
        channel="api",
        thread_id="thr_1",
        requester_id="alice",
        tool_name="create_incident_ticket",
        arguments={"title": "DB outage", "summary": "Primary failover"},
        risk_tier="write",
    )
    assert req.status == "pending"

    # Separation of duties blocks self-approval
    with pytest.raises(ApprovalError, match="Separation of duties"):
        store.approve(req.id, "alice", tenant="acme", enforce_sod=True)

    # Cross-tenant lookup/approve blocked
    assert store.get(req.id, tenant="other-tenant") is None

    # Different approver succeeds
    approved, changed = store.approve(req.id, "bob", tenant="acme", reason="LGTM")
    assert changed is True
    assert approved.status == "approved"
    assert approved.decided_by == "bob"

    # Idempotent repeat approve by same approver
    approved_again, changed_again = store.approve(req.id, "bob", tenant="acme")
    assert changed_again is False
    assert approved_again.status == "approved"

    executed = store.mark_executed(req.id, '{"ticket_id":"INC-123"}')
    assert executed.status == "executed"
    assert "INC-123" in (executed.execution_output or "")


def test_approval_deny_and_ttl_expiry(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.db", default_ttl_seconds=60)
    req1 = store.create_request(
        tenant="acme",
        channel="cli",
        thread_id="thr_2",
        requester_id="alice",
        tool_name="run_maintenance_action",
        arguments={"action": "drain_node", "target": "node-1"},
        risk_tier="destructive",
    )
    denied, changed = store.deny(req1.id, "bob", tenant="acme", reason="Not during peak")
    assert changed is True
    assert denied.status == "denied"

    # Idempotent repeat deny
    _, changed2 = store.deny(req1.id, "bob", tenant="acme")
    assert changed2 is False

    # TTL expiration
    req2 = store.create_request(
        tenant="acme",
        channel="cli",
        thread_id="thr_3",
        requester_id="alice",
        tool_name="create_incident_ticket",
        arguments={"title": "Test", "summary": "Test"},
        risk_tier="write",
        ttl_seconds=1,
    )
    time.sleep(1.1)
    fetched = store.get(req2.id, tenant="acme")
    assert fetched is not None
    assert fetched.status == "expired"
    with pytest.raises(ApprovalError, match="expired"):
        store.approve(req2.id, "bob", tenant="acme")

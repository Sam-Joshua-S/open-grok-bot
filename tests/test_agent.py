"""End-to-end tests for AgentOrchestrator governance pipeline."""

from __future__ import annotations

from pathlib import Path

import pytest

from open_grok_bot.agent import build_runtime
from open_grok_bot.config import load_settings
from open_grok_bot.metrics import MetricsRegistry
from open_grok_bot.security.approvals import ApprovalError
from open_grok_bot.security.rbac import Principal

REPO_ROOT = Path(__file__).resolve().parents[1]


async def test_agent_read_write_approval_and_audit_flow(tmp_path: Path) -> None:
    settings = load_settings(
        data_dir=tmp_path / "data",
        docs_root=REPO_ROOT / "docs",
        rbac_policy_path=REPO_ROOT / "policies" / "rbac.example.yaml",
        use_mock_llm=True,
    )
    metrics_reg = MetricsRegistry()
    runtime = build_runtime(settings, use_mock=True, metrics_registry=metrics_reg)

    operator = Principal(user_id="alice", role="operator", tenant="acme", channel="cli")
    approver = Principal(user_id="bob", role="approver", tenant="acme", channel="cli")
    viewer = Principal(user_id="eve", role="viewer", tenant="acme", channel="cli")

    # 1. Read tool executes immediately and frames output
    res_read = await runtime.handle_message(operator, "Read the architecture doc")
    assert res_read.status == "completed"
    assert "read_doc" in res_read.tool_calls_executed
    assert "Open Grok Bot" in res_read.reply

    # 2. Write tool pauses for approval
    res_write = await runtime.handle_message(
        operator, "Create an incident ticket for payment latency spike"
    )
    assert res_write.status == "pending_approval"
    assert len(res_write.pending_approvals) == 1
    approval_id = res_write.pending_approvals[0].id

    # 3. Viewer cannot approve (RBAC)
    with pytest.raises(PermissionError):
        await runtime.approve_and_execute(viewer, approval_id)

    # 4. Operator cannot self-approve even if role allowed (SoD)
    same_user_approver = Principal(user_id="alice", role="approver", tenant="acme", channel="cli")
    with pytest.raises(ApprovalError, match="Separation of duties"):
        await runtime.approve_and_execute(same_user_approver, approval_id)

    # 5. Distinct approver approves and resumes execution
    executed = await runtime.approve_and_execute(approver, approval_id, reason="Verified")
    assert executed.status == "executed"
    assert "INC-" in (executed.execution_output or "")

    # 6. Audit chain is valid and captures all stages
    check = runtime.audit.verify_chain()
    assert check.valid is True
    assert check.checked_entries >= 6

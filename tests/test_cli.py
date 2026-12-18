"""Tests for the grok-bot Typer CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from typer.testing import CliRunner

from open_grok_bot.cli import app

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "policies" / "rbac.example.yaml"
FAKE_MCP_SCRIPT = Path(__file__).resolve().parent / "fixtures" / "fake_mcp_server.py"


def test_cli_ask_approve_audit_rbac_and_mcp(tmp_path: Path) -> None:
    runner = CliRunner()
    data_dir = tmp_path / "cli_data"

    # 1. ask --mock (creates pending approval)
    ask_res = runner.invoke(
        app,
        [
            "ask",
            "Create an incident ticket for elevated errors",
            "--mock",
            "--user",
            "alice",
            "--role",
            "operator",
            "--data-dir",
            str(data_dir),
            "--policy",
            str(POLICY_PATH),
            "--json",
        ],
    )
    assert ask_res.exit_code == 0, ask_res.output
    ask_data = json.loads(ask_res.output)
    assert ask_data["status"] == "pending_approval"
    approval_id = ask_data["pending_approvals"][0]["id"]

    # 2. approvals list
    list_res = runner.invoke(app, ["approvals", "list", "--data-dir", str(data_dir)])
    assert list_res.exit_code == 0
    assert approval_id in list_res.output

    # 3. approvals approve as bob
    approve_res = runner.invoke(
        app,
        [
            "approvals",
            "approve",
            approval_id,
            "--approver",
            "bob",
            "--role",
            "approver",
            "--reason",
            "CLI approved",
            "--data-dir",
            str(data_dir),
            "--policy",
            str(POLICY_PATH),
        ],
    )
    assert approve_res.exit_code == 0, approve_res.output
    assert json.loads(approve_res.output)["status"] == "executed"

    # 4. audit verify & tail
    verify_res = runner.invoke(app, ["audit", "verify", "--data-dir", str(data_dir)])
    assert verify_res.exit_code == 0
    assert json.loads(verify_res.output)["valid"] is True

    tail_res = runner.invoke(app, ["audit", "tail", "--limit", "5", "--data-dir", str(data_dir)])
    assert tail_res.exit_code == 0
    assert len(json.loads(tail_res.output)) >= 1

    # 5. rbac check
    ok_rbac = runner.invoke(
        app, ["rbac", "check", "read_doc", "--role", "viewer", "--policy", str(POLICY_PATH)]
    )
    assert ok_rbac.exit_code == 0
    denied_rbac = runner.invoke(
        app,
        [
            "rbac",
            "check",
            "run_maintenance_action",
            "--role",
            "viewer",
            "--policy",
            str(POLICY_PATH),
        ],
    )
    assert denied_rbac.exit_code == 1

    # 6. mcp list-tools against real local test MCP server
    mcp_res = runner.invoke(
        app,
        ["mcp", "list-tools", sys.executable, str(FAKE_MCP_SCRIPT)],
    )
    assert mcp_res.exit_code == 0, mcp_res.output
    tool_names = [t["name"] for t in json.loads(mcp_res.output)]
    assert "echo" in tool_names

"""Command-line interface for Open Grok Bot."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import typer
import uvicorn

from open_grok_bot.agent import build_runtime
from open_grok_bot.api.app import create_app
from open_grok_bot.config import load_settings
from open_grok_bot.logging import configure_logging
from open_grok_bot.mcp.client import MCPError, StdioMCPClient
from open_grok_bot.security.approvals import ApprovalError, ApprovalStatus
from open_grok_bot.security.audit import AuditLog
from open_grok_bot.security.rbac import ChannelName, Principal, RBACEngine

app = typer.Typer(
    name="grok-bot",
    help="Enterprise open-source multi-channel Grok assistant.",
    no_args_is_help=True,
)
approvals_app = typer.Typer(help="Inspect and act on pending tool approval requests.")
audit_app = typer.Typer(help="Inspect and verify the tamper-evident SHA-256 audit log.")
rbac_app = typer.Typer(help="Evaluate RBAC policies.")
mcp_app = typer.Typer(help="Interact with MCP tool servers.")

app.add_typer(approvals_app, name="approvals")
app.add_typer(audit_app, name="audit")
app.add_typer(rbac_app, name="rbac")
app.add_typer(mcp_app, name="mcp")


@app.command("ask")
def ask_cmd(
    prompt: str = typer.Argument(..., help="Prompt to send to Grok."),
    mock: bool = typer.Option(False, "--mock", help="Use offline MockGrokProvider (no API key)."),
    tenant: str = typer.Option("acme", "--tenant", help="Tenant identifier."),
    user: str = typer.Option("alice", "--user", help="Caller user ID."),
    role: str = typer.Option("operator", "--role", help="Caller RBAC role."),
    thread: str | None = typer.Option(None, "--thread", help="Optional conversation thread ID."),
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
    policy: Path = typer.Option(
        Path("./policies/rbac.example.yaml"), "--policy", help="RBAC policy YAML path."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Send a prompt through the full RBAC, approval, and audit pipeline."""
    settings = load_settings(
        data_dir=data_dir,
        rbac_policy_path=policy,
        use_mock_llm=mock,
    )
    runtime = build_runtime(settings, use_mock=mock)
    principal = Principal(user_id=user, role=role, tenant=tenant, channel="cli")
    result = asyncio.run(runtime.handle_message(principal, prompt, thread_id=thread))
    if json_output:
        typer.echo(result.model_dump_json(indent=2))
    else:
        typer.echo(result.reply)
        typer.echo(
            f"\n[status={result.status} thread={result.thread_id} cid={result.correlation_id}]"
        )


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("0.0.0.0", "--host", help="Bind host."),  # noqa: S104
    port: int = typer.Option(8080, "--port", help="Bind port."),
    mock: bool = typer.Option(False, "--mock", help="Use offline MockGrokProvider."),
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
    policy: Path = typer.Option(
        Path("./policies/rbac.example.yaml"), "--policy", help="RBAC policy YAML path."
    ),
) -> None:
    """Start the FastAPI REST & Slack webhook server."""
    settings = load_settings(
        api_host=host,
        api_port=port,
        data_dir=data_dir,
        rbac_policy_path=policy,
        use_mock_llm=mock,
    )
    configure_logging(settings.log_level)
    fastapi_app = create_app(settings=settings)
    uvicorn.run(fastapi_app, host=host, port=port)


@approvals_app.command("list")
def approvals_list_cmd(
    tenant: str | None = typer.Option(None, "--tenant", help="Filter by tenant."),
    status_filter: ApprovalStatus | None = typer.Option(None, "--status", help="Filter by status."),
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
) -> None:
    """List approval requests."""
    settings = load_settings(data_dir=data_dir, use_mock_llm=True)
    runtime = build_runtime(settings, use_mock=True)
    items = runtime.approvals.list_requests(tenant=tenant, status=status_filter)
    typer.echo(json.dumps([item.model_dump() for item in items], indent=2))


@approvals_app.command("approve")
def approvals_approve_cmd(
    approval_id: str = typer.Argument(..., help="Approval ID (e.g. apr_...)."),
    approver: str = typer.Option("bob", "--approver", help="Approver user ID."),
    role: str = typer.Option("approver", "--role", help="Approver role."),
    tenant: str = typer.Option("acme", "--tenant", help="Tenant identifier."),
    reason: str = typer.Option("", "--reason", help="Approval justification."),
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
    policy: Path = typer.Option(
        Path("./policies/rbac.example.yaml"), "--policy", help="RBAC policy YAML path."
    ),
) -> None:
    """Approve a pending request and execute the gated tool."""
    settings = load_settings(data_dir=data_dir, rbac_policy_path=policy, use_mock_llm=True)
    runtime = build_runtime(settings, use_mock=True)
    principal = Principal(user_id=approver, role=role, tenant=tenant, channel="cli")
    try:
        req = asyncio.run(runtime.approve_and_execute(principal, approval_id, reason=reason))
    except (ApprovalError, PermissionError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(req.model_dump_json(indent=2))


@approvals_app.command("deny")
def approvals_deny_cmd(
    approval_id: str = typer.Argument(..., help="Approval ID (e.g. apr_...)."),
    approver: str = typer.Option("bob", "--approver", help="Approver user ID."),
    role: str = typer.Option("approver", "--role", help="Approver role."),
    tenant: str = typer.Option("acme", "--tenant", help="Tenant identifier."),
    reason: str = typer.Option("", "--reason", help="Denial justification."),
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
    policy: Path = typer.Option(
        Path("./policies/rbac.example.yaml"), "--policy", help="RBAC policy YAML path."
    ),
) -> None:
    """Deny a pending approval request."""
    settings = load_settings(data_dir=data_dir, rbac_policy_path=policy, use_mock_llm=True)
    runtime = build_runtime(settings, use_mock=True)
    principal = Principal(user_id=approver, role=role, tenant=tenant, channel="cli")
    try:
        req = asyncio.run(runtime.deny_request(principal, approval_id, reason=reason))
    except (ApprovalError, PermissionError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(req.model_dump_json(indent=2))


@audit_app.command("tail")
def audit_tail_cmd(
    limit: int = typer.Option(20, "--limit", help="Number of recent entries."),
    tenant: str | None = typer.Option(None, "--tenant", help="Filter by tenant."),
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
) -> None:
    """Print recent hash-chained audit entries."""
    audit = AuditLog(data_dir / "open_grok_bot.db")
    entries = audit.tail(limit=limit, tenant=tenant)
    typer.echo(json.dumps([e.model_dump() for e in entries], indent=2))


@audit_app.command("verify")
def audit_verify_cmd(
    data_dir: Path = typer.Option(Path("./data"), "--data-dir", help="SQLite data directory."),
) -> None:
    """Verify SHA-256 hash chain integrity across the audit log."""
    audit = AuditLog(data_dir / "open_grok_bot.db")
    result = audit.verify_chain()
    typer.echo(result.model_dump_json(indent=2))
    if not result.valid:
        raise typer.Exit(code=1)


@rbac_app.command("check")
def rbac_check_cmd(
    tool: str = typer.Argument(..., help="Tool name to evaluate."),
    role: str = typer.Option("operator", "--role", help="Role name."),
    tenant: str = typer.Option("acme", "--tenant", help="Tenant identifier."),
    channel: ChannelName = typer.Option("cli", "--channel", help="Channel name."),
    policy: Path = typer.Option(
        Path("./policies/rbac.example.yaml"), "--policy", help="RBAC policy YAML path."
    ),
) -> None:
    """Evaluate whether a role/tenant/channel may invoke a tool."""
    engine = RBACEngine.from_yaml(policy)
    decision = engine.authorize_tool(
        Principal(user_id="cli-check", role=role, tenant=tenant, channel=channel),
        tool,
    )
    typer.echo(decision.model_dump_json(indent=2))
    if not decision.allowed:
        raise typer.Exit(code=1)


@mcp_app.command("list-tools")
def mcp_list_tools_cmd(
    command: list[str] = typer.Argument(..., help="Stdio MCP server command and arguments."),
) -> None:
    """Connect to a stdio MCP server and list its advertised tools."""
    settings = load_settings(use_mock_llm=True)

    async def _run() -> list[dict[str, object]]:
        async with StdioMCPClient(
            command, allowed_commands=settings.allowed_mcp_commands_set()
        ) as client:
            tools = await client.list_tools()
            return [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.input_schema,
                }
                for t in tools
            ]

    try:
        discovered = asyncio.run(_run())
    except MCPError as exc:
        typer.echo(f"MCP error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(discovered, indent=2))

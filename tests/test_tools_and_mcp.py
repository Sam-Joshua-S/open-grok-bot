"""Tests for ToolRegistry, built-in tools, and stdio/HTTP MCP JSON-RPC clients."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest

from open_grok_bot.mcp.client import (
    HttpMCPClient,
    MCPError,
    StdioMCPClient,
    register_mcp_tools,
)
from open_grok_bot.tools.builtins import register_builtin_tools
from open_grok_bot.tools.registry import ToolExecutionError, ToolRegistry, ToolSpec

FAKE_MCP_SCRIPT = Path(__file__).resolve().parent / "fixtures" / "fake_mcp_server.py"


async def test_registry_validation_timeout_and_truncation() -> None:
    registry = ToolRegistry(max_output_chars=20)

    async def slow_tool(_args: dict[str, object]) -> str:
        await asyncio.sleep(1.0)
        return "done"

    async def noisy_tool(args: dict[str, object]) -> str:
        return "A" * int(str(args["count"]))

    registry.register(
        ToolSpec(
            name="slow",
            description="Slow",
            parameters={"type": "object", "properties": {}},
            risk_tier="read",
            requires_approval=False,
            handler=slow_tool,
            timeout_seconds=0.05,
        )
    )
    registry.register(
        ToolSpec(
            name="noisy",
            description="Noisy",
            parameters={
                "type": "object",
                "properties": {"count": {"type": "integer"}},
                "required": ["count"],
            },
            risk_tier="read",
            requires_approval=False,
            handler=noisy_tool,
        )
    )

    with pytest.raises(ToolExecutionError, match="Invalid arguments"):
        await registry.execute("noisy", {})

    with pytest.raises(ToolExecutionError, match="timed out"):
        await registry.execute("slow", {})

    out = await registry.execute("noisy", {"count": 50})
    assert out.startswith("A" * 20)
    assert "truncated" in out


async def test_builtin_read_doc_sandbox_and_fetch_url_ssrf(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "guide.md").write_text("Hello enterprise guide", encoding="utf-8")

    registry = ToolRegistry()
    register_builtin_tools(
        registry,
        docs_root=docs,
        resolve_dns_for_ssrf=False,
        http_transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(302, headers={"location": "http://169.254.169.254/"})
                if "redirect" in str(req.url)
                else httpx.Response(200, text="public-ok")
            )
        ),
    )

    assert await registry.execute("read_doc", {"path": "guide.md"}) == "Hello enterprise guide"

    with pytest.raises(ToolExecutionError, match="Path traversal blocked"):
        await registry.execute("read_doc", {"path": "../secret.txt"})

    with pytest.raises(ToolExecutionError, match="SSRF check blocked"):
        await registry.execute("fetch_url", {"url": "http://169.254.169.254/latest/meta-data/"})

    with pytest.raises(ToolExecutionError, match="Redirect blocked"):
        await registry.execute("fetch_url", {"url": "https://93.184.216.34/redirect"})

    ok = json.loads(await registry.execute("fetch_url", {"url": "https://93.184.216.34/ok"}))
    assert ok["status_code"] == 200
    assert ok["body"] == "public-ok"


async def test_stdio_mcp_client_allowlist_env_sanitization_and_bridge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GROK_BOT_XAI_API_KEY", "xai-should-not-leak-123456")

    # Non-allowlisted executable rejected
    with pytest.raises(MCPError, match="not in allowed commands"):
        StdioMCPClient(["/bin/sh", "-c", "echo hi"])

    exe_name = Path(sys.executable).name
    registry = ToolRegistry()
    async with StdioMCPClient(
        [sys.executable, str(FAKE_MCP_SCRIPT)],
        allowed_commands=frozenset({exe_name, "python", "python3"}),
    ) as client:
        registered = await register_mcp_tools(registry, client, server_name="fake")
        assert registered == ["mcp:fake:echo", "mcp:fake:check_env"]

        echo_res = await registry.execute("mcp:fake:echo", {"text": "enterprise"})
        assert echo_res == "echo:enterprise"

        env_res = await registry.execute("mcp:fake:check_env", {"var": "GROK_BOT_XAI_API_KEY"})
        assert env_res == "present=False"


async def test_http_mcp_client_with_mock_transport() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        if method == "tools/list":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "tools": [
                            {
                                "name": "ping",
                                "description": "Ping remote MCP",
                                "inputSchema": {"type": "object", "properties": {}},
                            }
                        ]
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"content": [{"type": "text", "text": "pong"}]},
            },
        )

    client = HttpMCPClient(
        "https://93.184.216.34/mcp",
        enforce_ssrf=False,
        transport=httpx.MockTransport(handler),
    )
    tools = await client.list_tools()
    assert [t.name for t in tools] == ["ping"]
    assert await client.call_tool("ping", {}) == "pong"

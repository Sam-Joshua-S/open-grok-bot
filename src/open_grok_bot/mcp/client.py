"""JSON-RPC 2.0 Model Context Protocol (MCP) client for stdio and HTTP transports."""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import httpx

from open_grok_bot.security.guardrails import validate_url_ssrf
from open_grok_bot.tools.registry import RiskTier, ToolExecutionError, ToolRegistry, ToolSpec

_SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {"PATH", "HOME", "LANG", "LC_ALL", "PYTHONPATH", "VIRTUAL_ENV", "TMPDIR", "USER"}
)


class MCPError(RuntimeError):
    """Raised when an MCP transport or protocol error occurs."""


@dataclass(frozen=True)
class MCPToolDescriptor:
    """Tool metadata returned by an MCP server's tools/list method."""

    name: str
    description: str
    input_schema: dict[str, Any]


class MCPClient(Protocol):
    """Protocol for MCP clients across stdio and HTTP transports."""

    async def list_tools(self) -> list[MCPToolDescriptor]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> str: ...


def sanitize_subprocess_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal subprocess environment stripped of host secrets and tokens."""
    env = {k: v for k, v in os.environ.items() if k in _SAFE_ENV_KEYS}
    if extra_env:
        env.update(extra_env)
    return env


def _extract_tool_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            else:
                parts.append(json.dumps(item, ensure_ascii=False))
        return "\n".join(parts)
    return json.dumps(result, ensure_ascii=False)


class StdioMCPClient:
    """MCP JSON-RPC 2.0 client over a newline-delimited stdio subprocess."""

    def __init__(
        self,
        command: list[str],
        *,
        allowed_commands: frozenset[str] = frozenset({"python", "python3", "node", "npx", "uvx"}),
        extra_env: dict[str, str] | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        if not command:
            raise MCPError("MCP command cannot be empty")
        exe_name = Path(command[0]).name
        if exe_name not in allowed_commands:
            raise MCPError(
                f"MCP executable {exe_name!r} is not in allowed commands: "
                f"{sorted(allowed_commands)}"
            )
        self.command = command
        self.extra_env = extra_env
        self.timeout_seconds = timeout_seconds
        self._proc: asyncio.subprocess.Process | None = None
        self._req_id = 0
        self._initialized = False
        self._lock = asyncio.Lock()

    async def start(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            return
        self._proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=sanitize_subprocess_env(self.extra_env),
        )
        self._initialized = False

    async def close(self) -> None:
        if self._proc is None:
            return
        if self._proc.returncode is None:
            self._proc.terminate()
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except TimeoutError:
                self._proc.kill()
                await self._proc.wait()
        self._proc = None
        self._initialized = False

    async def __aenter__(self) -> StdioMCPClient:
        await self.start()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def _send_raw(self, payload: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        line = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        self._proc.stdin.write(line)
        await self._proc.stdin.drain()

    async def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        await self.start()
        assert self._proc is not None and self._proc.stdout is not None
        self._req_id += 1
        req_id = self._req_id
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        }
        await self._send_raw(payload)
        try:
            raw_line = await asyncio.wait_for(
                self._proc.stdout.readline(), timeout=self.timeout_seconds
            )
        except TimeoutError as exc:
            raise MCPError(f"MCP server timed out on {method}") from exc
        if not raw_line:
            raise MCPError(f"MCP server closed stdout while handling {method}")
        resp: dict[str, Any] = json.loads(raw_line.decode("utf-8"))
        if "error" in resp and resp["error"] is not None:
            raise MCPError(f"MCP error on {method}: {resp['error']}")
        result = resp.get("result")
        return result if isinstance(result, dict) else {"value": result}

    async def _ensure_initialized(self) -> None:
        if self._initialized:
            return
        await self._request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "open-grok-bot", "version": "0.1.0"},
            },
        )
        await self._send_raw(
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
        )
        self._initialized = True

    async def list_tools(self) -> list[MCPToolDescriptor]:
        async with self._lock:
            await self._ensure_initialized()
            result = await self._request("tools/list")
        tools: list[MCPToolDescriptor] = []
        for item in result.get("tools") or []:
            tools.append(
                MCPToolDescriptor(
                    name=str(item["name"]),
                    description=str(item.get("description", "")),
                    input_schema=dict(
                        item.get("inputSchema") or {"type": "object", "properties": {}}
                    ),
                )
            )
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        async with self._lock:
            await self._ensure_initialized()
            result = await self._request("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError"):
            raise MCPError(f"MCP tool {name!r} returned error: {_extract_tool_text(result)}")
        return _extract_tool_text(result)


class HttpMCPClient:
    """MCP JSON-RPC 2.0 client over HTTP POST."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 15.0,
        enforce_ssrf: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.endpoint_url = (
            validate_url_ssrf(endpoint_url) if enforce_ssrf else endpoint_url.strip()
        )
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        self._req_id = 0

    async def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": method,
            "params": params or {},
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            resp = await client.post(self.endpoint_url, json=payload, headers=self.headers)
            if resp.status_code >= 400:
                raise MCPError(f"MCP HTTP {resp.status_code}: {resp.text[:300]}")
            body: dict[str, Any] = resp.json()
            if body.get("error") is not None:
                raise MCPError(f"MCP error on {method}: {body['error']}")
            result = body.get("result")
            return result if isinstance(result, dict) else {"value": result}

    async def list_tools(self) -> list[MCPToolDescriptor]:
        result = await self._request("tools/list")
        return [
            MCPToolDescriptor(
                name=str(item["name"]),
                description=str(item.get("description", "")),
                input_schema=dict(item.get("inputSchema") or {"type": "object", "properties": {}}),
            )
            for item in result.get("tools") or []
        ]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        result = await self._request("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError"):
            raise MCPError(f"MCP tool {name!r} returned error: {_extract_tool_text(result)}")
        return _extract_tool_text(result)


async def register_mcp_tools(
    registry: ToolRegistry,
    client: MCPClient,
    *,
    server_name: str,
    risk_tier: RiskTier = "read",
    requires_approval: bool = False,
    timeout_seconds: float = 15.0,
) -> list[str]:
    """Discover tools from an MCP server and bridge them into the ToolRegistry."""
    discovered = await client.list_tools()
    registered: list[str] = []
    for desc in discovered:
        full_name = f"mcp:{server_name}:{desc.name}"

        async def _handler(args: dict[str, Any], _tool_name: str = desc.name) -> str:
            try:
                return await client.call_tool(_tool_name, args)
            except MCPError as exc:
                raise ToolExecutionError(str(exc)) from exc

        registry.register(
            ToolSpec(
                name=full_name,
                description=f"[MCP:{server_name}] {desc.description}",
                parameters=desc.input_schema,
                risk_tier=risk_tier,
                requires_approval=requires_approval,
                handler=_handler,
                timeout_seconds=timeout_seconds,
            )
        )
        registered.append(full_name)
    return registered

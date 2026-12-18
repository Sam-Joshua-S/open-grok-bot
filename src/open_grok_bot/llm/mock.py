"""Deterministic offline Mock Grok provider for local demos and end-to-end tests."""

from __future__ import annotations

import re
import uuid
from typing import Any

from open_grok_bot.llm.base import ChatMessage, LLMResponse, TokenUsage, ToolCall

_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


class MockGrokProvider:
    """Offline deterministic Grok simulator supporting tool-calling workflows."""

    model: str = "grok-mock-1"

    async def complete(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        available: set[str] = set()
        for tool in tools or []:
            fn = tool.get("function") or {}
            name = fn.get("name")
            if isinstance(name, str):
                available.add(name)

        prompt_tokens = sum(max(1, len(m.content) // 4) for m in messages)

        if messages and messages[-1].role == "tool":
            tool_name = messages[-1].name or "tool"
            snippet = messages[-1].content.strip()[:500]
            reply = f"[Mock Grok] Completed '{tool_name}':\n{snippet}"
            completion_tokens = max(1, len(reply) // 4)
            return LLMResponse(
                content=reply,
                usage=TokenUsage(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=prompt_tokens + completion_tokens,
                ),
                model=self.model,
            )

        user_text = ""
        for msg in reversed(messages):
            if msg.role == "user":
                user_text = msg.content
                break
        lower = user_text.lower()

        tool_call: ToolCall | None = None

        if any(k in lower for k in ("maintenance", "drain", "restart", "purge")) and (
            "run_maintenance_action" in available
        ):
            tool_call = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="run_maintenance_action",
                arguments={"action": "restart_worker", "target": "payments-api"},
            )
        elif any(k in lower for k in ("incident", "ticket", "outage", "page")) and (
            "create_incident_ticket" in available
        ):
            tool_call = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="create_incident_ticket",
                arguments={
                    "title": user_text[:80] or "Production incident",
                    "severity": "sev2",
                    "summary": f"Opened via Open Grok Bot: {user_text[:200]}",
                },
            )
        elif "fetch" in lower and _URL_RE.search(user_text) and "fetch_url" in available:
            match = _URL_RE.search(user_text)
            assert match is not None
            tool_call = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="fetch_url",
                arguments={"url": match.group(0)},
            )
        elif any(k in lower for k in ("read doc", "architecture", "threat model", "runbook")) and (
            "read_doc" in available
        ):
            doc_path = "threat-model.md" if "threat" in lower else "architecture.md"
            tool_call = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="read_doc",
                arguments={"path": doc_path},
            )
        elif "mcp" in lower:
            mcp_tools = sorted(t for t in available if t.startswith("mcp:"))
            if mcp_tools:
                tool_call = ToolCall(
                    id=f"call_{uuid.uuid4().hex[:8]}",
                    name=mcp_tools[0],
                    arguments={"text": user_text},
                )

        if tool_call is not None:
            return LLMResponse(
                content="",
                tool_calls=[tool_call],
                usage=TokenUsage(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=20,
                    total_tokens=prompt_tokens + 20,
                ),
                model=self.model,
                finish_reason="tool_calls",
            )

        reply = f"[Mock Grok] Acknowledged: {user_text}"
        completion_tokens = max(1, len(reply) // 4)
        return LLMResponse(
            content=reply,
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
            model=self.model,
        )

"""Tests for XaiGrokProvider and MockGrokProvider."""

from __future__ import annotations

import json

import httpx
import pytest

from open_grok_bot.llm.base import ChatMessage
from open_grok_bot.llm.mock import MockGrokProvider
from open_grok_bot.llm.xai import XaiGrokError, XaiGrokProvider


async def test_xai_provider_retries_503_and_parses_tool_calls() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        assert request.headers["Authorization"] == "Bearer xai-test-key-12345"
        if attempts == 1:
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(
            200,
            json={
                "model": "grok-4",
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "read_doc",
                                        "arguments": json.dumps({"path": "architecture.md"}),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    provider = XaiGrokProvider(
        api_key="xai-test-key-12345",
        max_retries=2,
        backoff_base_seconds=0.01,
        transport=httpx.MockTransport(handler),
    )
    resp = await provider.complete([ChatMessage(role="user", content="Read architecture")])
    assert attempts == 2
    assert resp.usage.total_tokens == 15
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].name == "read_doc"
    assert resp.tool_calls[0].arguments == {"path": "architecture.md"}


async def test_xai_provider_raises_on_401() -> None:
    provider = XaiGrokProvider(
        api_key="xai-invalid-key-12345",
        max_retries=1,
        backoff_base_seconds=0.01,
        transport=httpx.MockTransport(lambda _req: httpx.Response(401, text="Unauthorized")),
    )
    with pytest.raises(XaiGrokError, match="HTTP 401"):
        await provider.complete([ChatMessage(role="user", content="Hi")])


async def test_mock_provider_emits_deterministic_tool_calls() -> None:
    mock = MockGrokProvider()
    tools = [
        {"type": "function", "function": {"name": "create_incident_ticket"}},
        {"type": "function", "function": {"name": "read_doc"}},
    ]
    resp = await mock.complete(
        [ChatMessage(role="user", content="Please create an incident ticket for API outage")],
        tools=tools,
    )
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].name == "create_incident_ticket"

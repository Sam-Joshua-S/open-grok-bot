"""Async xAI Grok chat completions provider with retry, backoff, and tool calling."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

from open_grok_bot.llm.base import ChatMessage, LLMResponse, TokenUsage, ToolCall
from open_grok_bot.logging import get_logger

logger = get_logger(__name__)

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})


class XaiGrokError(RuntimeError):
    """Raised when the xAI Grok API returns an unrecoverable error."""


def _serialize_message(msg: ChatMessage) -> dict[str, Any]:
    payload: dict[str, Any] = {"role": msg.role, "content": msg.content}
    if msg.role == "assistant" and msg.tool_calls:
        payload["tool_calls"] = [
            {
                "id": tc.id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                },
            }
            for tc in msg.tool_calls
        ]
    if msg.role == "tool":
        if msg.tool_call_id:
            payload["tool_call_id"] = msg.tool_call_id
        if msg.name:
            payload["name"] = msg.name
    return payload


class XaiGrokProvider:
    """Async client for xAI's OpenAI-compatible /v1/chat/completions endpoint."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.x.ai/v1",
        model: str = "grok-4",
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not api_key:
            raise ValueError("xAI API key is required for XaiGrokProvider")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self._transport = transport

    async def complete(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [_serialize_message(m) for m in messages],
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        url = f"{self.base_url}/chat/completions"

        last_error: Exception | None = None
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self._transport,
        ) as client:
            for attempt in range(self.max_retries + 1):
                try:
                    resp = await client.post(url, json=body, headers=headers)
                    if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                        delay = self.backoff_base_seconds * (2**attempt)
                        logger.warning(
                            "xAI transient status %s; retrying in %.2fs",
                            resp.status_code,
                            delay,
                        )
                        await asyncio.sleep(delay)
                        continue
                    if resp.status_code >= 400:
                        raise XaiGrokError(
                            f"xAI API returned HTTP {resp.status_code}: {resp.text[:300]}"
                        )
                    return self._parse_response(resp.json())
                except (httpx.TimeoutException, httpx.NetworkError) as exc:
                    last_error = exc
                    if attempt < self.max_retries:
                        delay = self.backoff_base_seconds * (2**attempt)
                        logger.warning("xAI network/timeout error; retrying in %.2fs", delay)
                        await asyncio.sleep(delay)
                        continue
                    raise XaiGrokError(f"xAI API request failed: {exc}") from exc

        raise XaiGrokError(f"xAI API request failed after retries: {last_error}")

    def _parse_response(self, data: dict[str, Any]) -> LLMResponse:
        choices = data.get("choices") or []
        if not choices:
            raise XaiGrokError("xAI API returned empty choices")
        choice = choices[0]
        message = choice.get("message") or {}
        content = str(message.get("content") or "")
        finish_reason = str(choice.get("finish_reason") or "stop")

        parsed_calls: list[ToolCall] = []
        for raw_call in message.get("tool_calls") or []:
            fn = raw_call.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, str):
                try:
                    args = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError:
                    args = {}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                args = {}
            parsed_calls.append(
                ToolCall(
                    id=str(raw_call.get("id") or "call_0"),
                    name=str(fn.get("name") or ""),
                    arguments=args,
                )
            )

        usage_raw = data.get("usage") or {}
        usage = TokenUsage(
            prompt_tokens=int(usage_raw.get("prompt_tokens") or 0),
            completion_tokens=int(usage_raw.get("completion_tokens") or 0),
            total_tokens=int(usage_raw.get("total_tokens") or 0),
        )
        return LLMResponse(
            content=content,
            tool_calls=parsed_calls,
            usage=usage,
            model=str(data.get("model") or self.model),
            finish_reason=finish_reason,
        )

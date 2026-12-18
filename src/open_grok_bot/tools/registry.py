"""Typed tool registry with JSON Schema validation, risk tiers, and execution timeouts."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

import jsonschema

RiskTier = Literal["read", "write", "destructive"]
ToolHandler = Callable[[dict[str, Any]], Awaitable[str]]


class ToolExecutionError(RuntimeError):
    """Raised when a tool fails validation, times out, or raises an error."""


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and async handler for a registered tool."""

    name: str
    description: str
    parameters: dict[str, Any]
    risk_tier: RiskTier
    requires_approval: bool
    handler: ToolHandler
    timeout_seconds: float = 15.0

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    """Stores tool specifications and executes them with validation and resource bounds."""

    def __init__(self, *, max_output_chars: int = 8_000) -> None:
        self._tools: dict[str, ToolSpec] = {}
        self.max_output_chars = max_output_chars

    def register(self, spec: ToolSpec) -> None:
        """Register or replace a tool specification."""
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        """Look up a tool by name."""
        return self._tools.get(name)

    def list_specs(self) -> list[ToolSpec]:
        """Return all registered tools sorted by name."""
        return [self._tools[k] for k in sorted(self._tools)]

    def to_openai_tools(self, allowed_names: set[str] | None = None) -> list[dict[str, Any]]:
        """Serialize registered tools to OpenAI/xAI function-calling format."""
        return [
            spec.to_openai_schema()
            for spec in self.list_specs()
            if allowed_names is None or spec.name in allowed_names
        ]

    @staticmethod
    def validate_arguments(spec: ToolSpec, arguments: dict[str, Any]) -> None:
        """Validate tool arguments against the tool's JSON Schema."""
        try:
            jsonschema.validate(instance=arguments, schema=spec.parameters)
        except jsonschema.ValidationError as exc:
            raise ToolExecutionError(
                f"Invalid arguments for tool {spec.name!r}: {exc.message}"
            ) from exc

    async def execute(self, name: str, arguments: dict[str, Any]) -> str:
        """Validate arguments and invoke the tool with timeout and output truncation."""
        spec = self._tools.get(name)
        if spec is None:
            raise ToolExecutionError(f"Unknown tool: {name!r}")
        self.validate_arguments(spec, arguments)
        try:
            result = await asyncio.wait_for(
                spec.handler(arguments),
                timeout=spec.timeout_seconds,
            )
        except TimeoutError as exc:
            raise ToolExecutionError(
                f"Tool {name!r} timed out after {spec.timeout_seconds}s"
            ) from exc
        except ToolExecutionError:
            raise
        except Exception as exc:
            raise ToolExecutionError(f"Tool {name!r} failed: {exc}") from exc

        if len(result) > self.max_output_chars:
            return (
                result[: self.max_output_chars]
                + f"\n...[truncated {len(result) - self.max_output_chars} chars]"
            )
        return result

"""Built-in enterprise tools across read, write, and destructive risk tiers."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from open_grok_bot.security.guardrails import SSRFError, validate_url_ssrf
from open_grok_bot.tools.registry import ToolExecutionError, ToolRegistry, ToolSpec


def register_builtin_tools(
    registry: ToolRegistry,
    *,
    docs_root: Path,
    timeout_seconds: float = 15.0,
    http_transport: httpx.AsyncBaseTransport | None = None,
    resolve_dns_for_ssrf: bool = True,
) -> None:
    """Register the four standard built-in tools on registry."""
    root = docs_root.resolve()

    async def read_doc(args: dict[str, Any]) -> str:
        rel_path = str(args["path"]).strip()
        candidate = (root / rel_path).resolve()
        if not candidate.is_relative_to(root):
            raise ToolExecutionError("Path traversal blocked: target escapes docs_root")
        if not candidate.exists() or not candidate.is_file():
            raise ToolExecutionError(f"Document not found: {rel_path}")
        return candidate.read_text(encoding="utf-8", errors="replace")

    async def fetch_url(args: dict[str, Any]) -> str:
        url = str(args["url"]).strip()
        try:
            safe_url = validate_url_ssrf(url, resolve_dns=resolve_dns_for_ssrf)
        except SSRFError as exc:
            raise ToolExecutionError(f"SSRF check blocked URL: {exc}") from exc

        async with httpx.AsyncClient(
            timeout=timeout_seconds,
            follow_redirects=False,
            transport=http_transport,
        ) as client:
            resp = await client.get(safe_url)
            if 300 <= resp.status_code < 400:
                location = resp.headers.get("location", "")
                raise ToolExecutionError(
                    f"Redirect blocked by SSRF policy (HTTP {resp.status_code} -> {location})"
                )
            return json.dumps(
                {
                    "url": safe_url,
                    "status_code": resp.status_code,
                    "content_type": resp.headers.get("content-type", ""),
                    "body": resp.text[:4_000],
                },
                ensure_ascii=False,
            )

    async def create_incident_ticket(args: dict[str, Any]) -> str:
        ticket_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        record = {
            "ticket_id": ticket_id,
            "title": str(args["title"]),
            "severity": str(args.get("severity", "sev3")),
            "summary": str(args["summary"]),
            "status": "open",
            "created_at": datetime.now(tz=UTC).isoformat(),
        }
        return json.dumps(record, ensure_ascii=False)

    async def run_maintenance_action(args: dict[str, Any]) -> str:
        record = {
            "action": str(args["action"]),
            "target": str(args["target"]),
            "status": "completed",
            "executed_at": datetime.now(tz=UTC).isoformat(),
        }
        return json.dumps(record, ensure_ascii=False)

    registry.register(
        ToolSpec(
            name="read_doc",
            description="Read a documentation file from the sandboxed docs directory.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative path inside the docs directory.",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            risk_tier="read",
            requires_approval=False,
            handler=read_doc,
            timeout_seconds=timeout_seconds,
        )
    )

    registry.register(
        ToolSpec(
            name="fetch_url",
            description="Fetch a public HTTP/HTTPS URL with SSRF protection.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Public http:// or https:// URL."}
                },
                "required": ["url"],
                "additionalProperties": False,
            },
            risk_tier="read",
            requires_approval=False,
            handler=fetch_url,
            timeout_seconds=timeout_seconds,
        )
    )

    registry.register(
        ToolSpec(
            name="create_incident_ticket",
            description="Create an incident ticket in the issue tracker (requires approval).",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["sev1", "sev2", "sev3", "sev4"]},
                    "summary": {"type": "string", "minLength": 1},
                },
                "required": ["title", "summary"],
                "additionalProperties": False,
            },
            risk_tier="write",
            requires_approval=True,
            handler=create_incident_ticket,
            timeout_seconds=timeout_seconds,
        )
    )

    registry.register(
        ToolSpec(
            name="run_maintenance_action",
            description=(
                "Run a destructive maintenance action on a service (requires approval + SoD)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["drain_node", "rotate_cache", "restart_worker"],
                    },
                    "target": {"type": "string", "minLength": 1},
                },
                "required": ["action", "target"],
                "additionalProperties": False,
            },
            risk_tier="destructive",
            requires_approval=True,
            handler=run_maintenance_action,
            timeout_seconds=timeout_seconds,
        )
    )

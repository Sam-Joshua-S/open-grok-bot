"""Minimal JSON-RPC 2.0 stdio MCP server used as an automated test fixture."""

from __future__ import annotations

import json
import os
import sys
from typing import Any


def _respond(req_id: Any, result: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            _respond(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake-mcp", "version": "0.1.0"},
                },
            )
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            _respond(
                req_id,
                {
                    "tools": [
                        {
                            "name": "echo",
                            "description": "Echo input text back.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"text": {"type": "string"}},
                                "required": ["text"],
                            },
                        },
                        {
                            "name": "check_env",
                            "description": "Report whether a sensitive env var is present.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"var": {"type": "string"}},
                                "required": ["var"],
                            },
                        },
                    ]
                },
            )
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "echo":
                _respond(
                    req_id,
                    {"content": [{"type": "text", "text": f"echo:{args.get('text', '')}"}]},
                )
            elif name == "check_env":
                var = str(args.get("var", ""))
                present = var in os.environ
                _respond(
                    req_id,
                    {"content": [{"type": "text", "text": f"present={present}"}]},
                )
            else:
                _respond(
                    req_id,
                    {"isError": True, "content": [{"type": "text", "text": f"unknown:{name}"}]},
                )


if __name__ == "__main__":
    main()

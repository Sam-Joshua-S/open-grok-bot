# Architecture

## Overview

Open Grok Bot is structured as a layered, security-first enterprise assistant powered by xAI Grok. Every request—whether from the CLI, REST API, or Slack—flows through the same `AgentOrchestrator` governance pipeline.

## Layers

1. **Channel Adapters (`cli.py`, `api/app.py`, `channels/slack.py`)**
   - Authenticate callers into a typed `Principal(user_id, role, tenant, channel)`.
   - Enforce Bearer API-key authentication + sliding-window rate limiting on REST endpoints.
   - Enforce HMAC-SHA256 (`v0=...`) signature verification and 5-minute replay protection on Slack webhooks.

2. **Agent Orchestrator (`agent.py`)**
   - Persists conversation state in SQLite scoped by `(tenant, channel, thread_id)`.
   - Filters tool schemas exposed to Grok by RBAC permissions and re-verifies RBAC at execution time.
   - Enforces step limits (`max_agent_steps`) and token budgets (`max_token_budget`).

3. **Security & Governance (`security/`)**
   - **RBAC (`rbac.py`)**: YAML policy engine with tenant isolation, channel allowlists, role overrides, and explicit-deny precedence.
   - **Approvals (`approvals.py`)**: Persistent SQLite approval queue with TTL expiry, separation of duties (`requester != approver`), and idempotent approve/deny.
   - **Guardrails (`guardrails.py`)**: Regex secret redaction, SSRF URL/IP validation, prompt-injection detection, and `<untrusted_tool_output>` framing.
   - **Audit Log (`audit.py`)**: Append-only SQLite + JSONL log with SHA-256 hash chaining (`prev_hash -> entry_hash`).

4. **Tools & MCP (`tools/`, `mcp/`)**
   - Typed `ToolRegistry` with JSON Schema validation, risk tiers (`read`, `write`, `destructive`), timeouts, and output truncation.
   - JSON-RPC 2.0 MCP client supporting allowlisted stdio subprocesses (with sanitized environment variables) and SSRF-checked HTTP transports.

5. **Observability (`logging.py`, `metrics.py`)**
   - Structured JSON logs with per-request correlation IDs and automatic secret scrubbing.
   - Prometheus text exposition endpoint at `GET /metrics`.

# Open Grok Bot

Enterprise-grade open-source multi-channel **xAI Grok** assistant with **MCP tool integration**, **fail-closed RBAC**, **human-in-the-loop approvals**, **SSRF & secret guardrails**, and **tamper-evident SHA-256 audit logs**.

## Architecture

```mermaid
flowchart LR
    CLI[CLI] --> ORCH[AgentOrchestrator]
    API[FastAPI REST API<br/>Bearer Auth + Rate Limit] --> ORCH
    SLACK[Slack Events & Block Kit<br/>HMAC-SHA256 + 5m Replay Guard] --> ORCH

    ORCH --> RBAC[RBAC Engine<br/>Tenant / Channel / Role]
    ORCH --> LLM[LLMProvider<br/>xAI Grok / MockGrok]
    ORCH --> APR[Approval Engine<br/>SQLite + TTL + SoD]
    ORCH --> GRD[Guardrails<br/>Secret Redaction + SSRF + Framing]
    ORCH --> REG[ToolRegistry<br/>JSON Schema + Timeouts]
    REG --> BUILTIN[Built-in Tools<br/>read / write / destructive]
    REG --> MCP[MCP Client<br/>Stdio Allowlist / HTTP]
    ORCH --> AUDIT[Audit Log<br/>SQLite + JSONL SHA-256 Chain]
    ORCH --> OBS[JSON Logs + /metrics]
```

## 30-Second Quickstart (Offline, No API Key Required)

Try the full governance loop—agent tool call, human approval, separation of duties, and cryptographic audit verification—using `--mock`:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1. Operator asks Grok to open an incident ticket (write tool -> paused for approval)
grok-bot ask "Create an incident ticket for elevated 5xx errors in payments" --mock --user alice --role operator

# 2. List pending approvals and copy the apr_... ID
grok-bot approvals list --status pending

# 3. Approver (bob != alice, enforcing separation of duties) approves and executes it
grok-bot approvals approve <APPROVAL_ID> --approver bob --role approver --reason "Confirmed on dashboard"

# 4. Verify the SHA-256 hash-chained audit log
grok-bot audit verify
```

## Running with xAI Grok

```bash
cp .env.example .env
# Set GROK_BOT_XAI_API_KEY=xai-... in .env
grok-bot ask "Read the architecture doc and summarize key security controls"
grok-bot serve --host 0.0.0.0 --port 8080
```

## Key Features

- **xAI Grok Provider (`llm/xai.py`)**: Async `httpx` client for `https://api.x.ai/v1/chat/completions` with tool calling, exponential backoff retries, timeouts, token accounting, and `MockGrokProvider` for deterministic offline testing.
- **Fail-Closed RBAC (`security/rbac.py`)**: YAML-driven policy engine supporting `viewer`, `operator`, `approver`, and `admin` roles, tenant isolation, channel allowlists, and explicit-deny precedence.
- **Human-in-the-Loop Approvals (`security/approvals.py`)**: SQLite-backed persistent queue for `write` and `destructive` tools with TTL expiry, separation of duties (`requester != approver`), and idempotent approve/deny.
- **Security Guardrails (`security/guardrails.py`)**: Automatic secret redaction (xAI/GitHub/AWS/Slack/Bearer/PEM), SSRF URL/IP validation blocking private/loopback/metadata ranges, prompt-injection detection, and `<untrusted_tool_output>` framing.
- **Tamper-Evident Audit Log (`security/audit.py`)**: Append-only SQLite + optional JSONL log with SHA-256 hash chaining and `verify_chain()` integrity checks.
- **MCP Client (`mcp/client.py`)**: JSON-RPC 2.0 client for stdio subprocesses (with executable allowlist & sanitized env) and HTTP transports, bridging `tools/list` and `tools/call` directly into Grok tool calls.
- **Multi-Channel Interfaces**:
  - **REST API (`api/app.py`)**: `/healthz`, `/readyz`, `/metrics`, `/v1/chat`, `/v1/approvals`, `/v1/audit`, `/v1/audit/verify` with Bearer API-key auth and sliding-window rate limiting.
  - **Slack Adapter (`channels/slack.py`)**: `/webhooks/slack/events` and `/webhooks/slack/actions` with HMAC-SHA256 verification, 5-minute replay protection, thread-scoped sessions, and Block Kit Approve/Deny buttons.
  - **CLI (`cli.py`)**: `ask`, `serve`, `approvals`, `audit`, `rbac`, and `mcp list-tools`.

## REST API Example

```bash
# Start server in mock mode
grok-bot serve --mock --port 8080

# Chat as operator (alice)
curl -s -X POST http://127.0.0.1:8080/v1/chat \
  -H "Authorization: Bearer dev-operator-key" \
  -H "Content-Type: application/json" \
  -d '{"message": "Create an incident ticket for database failover"}' | jq

# Approve as approver (bob)
curl -s -X POST http://127.0.0.1:8080/v1/approvals/<APPROVAL_ID>/approve \
  -H "Authorization: Bearer dev-approver-key" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Approved by on-call"}' | jq

# Verify audit chain & inspect Prometheus metrics
curl -s -H "Authorization: Bearer dev-admin-key" http://127.0.0.1:8080/v1/audit/verify | jq
curl -s http://127.0.0.1:8080/metrics
```

## Docker

```bash
docker build -t open-grok-bot:local .
docker run --rm -p 8080:8080 -e GROK_BOT_USE_MOCK_LLM=true open-grok-bot:local
```

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE).

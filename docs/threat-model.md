# Threat Model

| Threat | Mitigation in Open Grok Bot |
| --- | --- |
| **Prompt Injection via Tool Output** | All tool outputs are scanned for injection patterns, stripped of secrets, and wrapped in `<untrusted_tool_output>` delimiters with a system prompt instructing the model to treat them strictly as data. |
| **Unauthorized Privilege Escalation** | Fail-closed RBAC checks tenant, channel, role, and explicit deny rules before exposing tools AND before executing any tool call. |
| **Unilateral Destructive Actions** | `write` and `destructive` tools pause in the SQLite approval queue; separation of duties prevents a requester from approving their own request. |
| **SSRF / Cloud Metadata Exfiltration** | `fetch_url` and `HttpMCPClient` restrict schemes to HTTP/HTTPS, block localhost/internal hostnames and non-global IP ranges (private, loopback, link-local `169.254.169.254`), and reject redirects. |
| **Secret Leakage in Logs / Audit** | `redact_secrets` automatically scrubs xAI, GitHub, AWS, Slack, Bearer, and PEM private keys from JSON logs, audit payloads, and tool responses. |
| **Audit Log Tampering** | Every audit record computes `SHA-256(prev_hash, seq, timestamp, event_type, tenant, actor, channel, correlation_id, payload)`. Any modification or deletion breaks `verify_chain()`. |
| **Slack Webhook Spoofing & Replay** | Slack endpoints verify `X-Slack-Signature` via constant-time HMAC-SHA256 and reject timestamps older than 5 minutes. |
| **MCP Subprocess Secret Theft** | `StdioMCPClient` validates executables against an allowlist and strips host environment secrets (`GITHUB_TOKEN`, `GROK_BOT_*`, etc.) before spawning. |

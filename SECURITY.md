# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities via GitHub Private Vulnerability Reporting (Security Advisories) on this repository. Include:
- Affected component and version
- Reproduction steps or proof of concept
- Potential security impact and suggested remediation (if known)

We aim to acknowledge reports within 48 hours and publish a fix or mitigation promptly.

## Security Guarantees & Design Principles

- **Fail-closed RBAC**: Unknown tenants, unknown roles, and unlisted tools are denied by default.
- **Human-in-the-loop approvals**: Write and destructive tools require explicit approval with TTL expiration and optional separation of duties (requester != approver).
- **SSRF protection**: Outbound URL fetches enforce HTTP/HTTPS only, reject private/loopback/link-local/metadata IP ranges, and block redirects.
- **Secret redaction**: API keys, bearer tokens, GitHub/AWS/Slack tokens, and private keys are automatically redacted from logs, audit payloads, and untrusted tool outputs.
- **Tamper-evident audit trail**: Every event is appended to SQLite (and optional JSONL) with a SHA-256 hash chain verifiable via `grok-bot audit verify` or `GET /v1/audit/verify`.

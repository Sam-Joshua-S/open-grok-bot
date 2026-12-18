"""Security guardrails: secret redaction, SSRF validation, and untrusted output framing."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("xai_key", re.compile(r"\bxai-[A-Za-z0-9_\-]{12,}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")),
    (
        "kv_secret",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd)\s*([:=])\s*['\"]?([A-Za-z0-9_\-./+]{8,})['\"]?"
        ),
    ),
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b"
        ),
    ),
    (
        "system_prompt_exfil",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|show)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)\b"
        ),
    ),
    (
        "role_impersonation",
        re.compile(r"(?i)(?:<\|system\|>|<\|im_start\|>system|^system\s*:)"),
    ),
    (
        "tool_override",
        re.compile(
            r"(?i)\b(?:you\s+must\s+now\s+call|execute\s+immediately\s+without\s+approval)\b"
        ),
    ),
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)


class SSRFError(ValueError):
    """Raised when a URL fails SSRF safety validation."""


@dataclass(frozen=True)
class PromptInjectionFinding:
    """A suspicious prompt-injection pattern matched in untrusted content."""

    rule: str
    match: str


def redact_secrets(text: str) -> str:
    """Redact common credentials, API keys, bearer tokens, and private keys."""
    redacted = text
    for name, pattern in _SECRET_PATTERNS:
        if name == "bearer_token":
            redacted = pattern.sub("Bearer [REDACTED]", redacted)
        elif name == "kv_secret":
            redacted = pattern.sub(r"\1\2[REDACTED]", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def redact_obj(obj: Any) -> Any:
    """Recursively redact secrets from strings within mappings and sequences."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v) for v in obj)
    return obj


def _assert_public_ip(ip_str: str) -> None:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise SSRFError(f"Invalid IP address: {ip_str}") from exc
    if not ip.is_global:
        raise SSRFError(f"Blocked non-public IP address: {ip}")


def validate_url_ssrf(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that a URL is HTTP(S) and resolves only to public, globally routable IPs."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise SSRFError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise SSRFError("URL must include a hostname")
    if parsed.username or parsed.password:
        raise SSRFError("Credentials in URLs are not permitted")

    host = parsed.hostname.lower().rstrip(".")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFError(f"Blocked internal hostname: {host}")

    try:
        _assert_public_ip(host)
        return url.strip()
    except SSRFError:
        # Re-raise if it was a valid literal IP that failed is_global
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise

    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SSRFError(f"DNS resolution failed for {host}: {exc}") from exc
        if not infos:
            raise SSRFError(f"No DNS records found for {host}")
        for info in infos:
            sockaddr = info[4]
            ip_str = str(sockaddr[0])
            _assert_public_ip(ip_str)

    return url.strip()


def detect_prompt_injection(text: str) -> list[PromptInjectionFinding]:
    """Scan untrusted content for common prompt-injection patterns."""
    findings: list[PromptInjectionFinding] = []
    for rule, pattern in _INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(PromptInjectionFinding(rule=rule, match=match.group(0)))
    return findings


def frame_untrusted_output(tool_name: str, output: str) -> str:
    """Redact secrets, flag potential prompt injections, and wrap tool output as untrusted data."""
    clean = redact_secrets(output)
    findings = detect_prompt_injection(clean)
    safe_body = clean.replace("</untrusted_tool_output>", "&lt;/untrusted_tool_output&gt;")
    warning = f" suspicious_patterns={','.join(f.rule for f in findings)}" if findings else ""
    return (
        f'<untrusted_tool_output tool="{tool_name}"{warning}>\n'
        f"{safe_body}\n"
        "</untrusted_tool_output>"
    )

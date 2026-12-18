"""Slack Events API and Interactive Actions adapter with HMAC-SHA256 verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from open_grok_bot.agent import AgentOrchestrator
from open_grok_bot.config import Settings
from open_grok_bot.security.approvals import ApprovalError, ApprovalRequest
from open_grok_bot.security.rbac import Principal


class SlackSignatureError(ValueError):
    """Raised when a Slack webhook signature is missing, stale, or invalid."""


def verify_slack_signature(
    *,
    signing_secret: str,
    timestamp: str | None,
    signature: str | None,
    raw_body: bytes,
    max_age_seconds: int = 300,
    now: float | None = None,
) -> None:
    """Verify Slack v0 HMAC-SHA256 signature and enforce 5-minute replay protection."""
    if not signing_secret:
        raise SlackSignatureError("Slack signing secret is not configured")
    if not timestamp or not signature:
        raise SlackSignatureError("Missing Slack signature headers")
    try:
        ts_int = int(timestamp)
    except ValueError as exc:
        raise SlackSignatureError("Invalid Slack timestamp header") from exc

    current = time.time() if now is None else now
    if abs(current - ts_int) > max_age_seconds:
        raise SlackSignatureError("Slack request timestamp is outside the 5-minute replay window")

    basestring = f"v0:{timestamp}:{raw_body.decode('utf-8')}".encode()
    expected = (
        "v0="
        + hmac.new(
            signing_secret.encode("utf-8"),
            basestring,
            hashlib.sha256,
        ).hexdigest()
    )

    if not hmac.compare_digest(expected, signature):
        raise SlackSignatureError("Slack HMAC signature verification failed")


def build_approval_blocks(req: ApprovalRequest) -> list[dict[str, Any]]:
    """Build Slack Block Kit blocks with Approve and Deny buttons for a pending request."""
    args_preview = json.dumps(req.arguments, ensure_ascii=False)
    return [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"Approval Required: {req.tool_name}",
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Request ID:*\n`{req.id}`"},
                {"type": "mrkdwn", "text": f"*Risk Tier:*\n`{req.risk_tier}`"},
                {"type": "mrkdwn", "text": f"*Requester:*\n{req.requester_id}"},
                {"type": "mrkdwn", "text": f"*Tenant:*\n{req.tenant}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Arguments:*\n```{args_preview[:1000]}```",
            },
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": req.id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "style": "danger",
                    "action_id": "deny_request",
                    "value": req.id,
                },
            ],
        },
    ]


async def handle_slack_event(
    payload: dict[str, Any],
    orchestrator: AgentOrchestrator,
    settings: Settings,
) -> dict[str, Any]:
    """Handle a verified Slack Events API payload."""
    if payload.get("type") == "url_verification":
        return {"challenge": str(payload.get("challenge", ""))}

    event = payload.get("event")
    if not isinstance(event, dict):
        return {"ok": True, "ignored": True}

    if event.get("bot_id") or event.get("subtype") == "bot_message":
        return {"ok": True, "ignored": True}

    event_type = event.get("type")
    if event_type not in {"app_mention", "message"}:
        return {"ok": True, "ignored": True}

    text = str(event.get("text") or "").strip()
    user_id = str(event.get("user") or "slack-unknown")
    channel_id = str(event.get("channel") or "general")
    thread_ts = str(event.get("thread_ts") or event.get("ts") or "root")
    thread_id = f"slack:{channel_id}:{thread_ts}"

    principal = Principal(
        user_id=user_id,
        role=settings.slack_default_role,
        tenant=settings.slack_default_tenant,
        channel="slack",
    )
    result = await orchestrator.handle_message(principal, text, thread_id=thread_id)
    response: dict[str, Any] = {
        "ok": True,
        "thread_id": result.thread_id,
        "status": result.status,
        "text": result.reply,
    }
    if result.pending_approvals:
        response["blocks"] = build_approval_blocks(result.pending_approvals[0])
    return response


async def handle_slack_action(
    payload: dict[str, Any],
    orchestrator: AgentOrchestrator,
    settings: Settings,
) -> dict[str, Any]:
    """Handle a verified Slack Block Kit interactive Approve/Deny callback."""
    actions = payload.get("actions") or []
    if not actions:
        return {"ok": False, "text": "No action found in payload."}

    action = actions[0]
    action_id = str(action.get("action_id") or "")
    approval_id = str(action.get("value") or "")
    user_obj = payload.get("user") or {}
    actor_id = str(user_obj.get("id") or user_obj.get("username") or "slack-approver")

    principal = Principal(
        user_id=actor_id,
        role="approver",
        tenant=settings.slack_default_tenant,
        channel="slack",
    )

    try:
        if action_id == "approve_request":
            req = await orchestrator.approve_and_execute(
                principal, approval_id, reason="Approved via Slack Block Kit"
            )
            return {
                "ok": True,
                "replace_original": True,
                "status": req.status,
                "text": (
                    f"Approved `{req.id}` (`{req.tool_name}`) by {actor_id}. Status: {req.status}."
                ),
            }
        if action_id == "deny_request":
            req = await orchestrator.deny_request(
                principal, approval_id, reason="Denied via Slack Block Kit"
            )
            return {
                "ok": True,
                "replace_original": True,
                "status": req.status,
                "text": (f"Denied `{req.id}` (`{req.tool_name}`) by {actor_id}."),
            }
    except (ApprovalError, PermissionError) as exc:
        return {
            "ok": False,
            "response_type": "ephemeral",
            "text": f"Action rejected: {exc}",
        }

    return {"ok": False, "text": f"Unsupported action_id: {action_id}"}

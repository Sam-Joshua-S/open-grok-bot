"""FastAPI REST API & Slack webhook server for Open Grok Bot."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from open_grok_bot import __version__
from open_grok_bot.agent import AgentOrchestrator, AgentTurnResult, build_runtime
from open_grok_bot.api.ratelimit import SlidingWindowRateLimiter
from open_grok_bot.channels.slack import (
    SlackSignatureError,
    handle_slack_action,
    handle_slack_event,
    verify_slack_signature,
)
from open_grok_bot.config import Settings, load_settings
from open_grok_bot.security.approvals import ApprovalError, ApprovalRequest, ApprovalStatus
from open_grok_bot.security.audit import AuditEntry, AuditVerificationResult
from open_grok_bot.security.rbac import Principal


class ChatRequest(BaseModel):
    """Incoming REST chat prompt."""

    message: str = Field(..., min_length=1, max_length=16_000)
    thread_id: str | None = None


class ApprovalDecisionBody(BaseModel):
    """Optional justification for an approve or deny decision."""

    reason: str = ""


def create_app(
    settings: Settings | None = None,
    orchestrator: AgentOrchestrator | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or load_settings()
    runtime = orchestrator or build_runtime(cfg)
    api_keys = cfg.parsed_api_keys()
    limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )

    app = FastAPI(
        title="Open Grok Bot",
        version=__version__,
        description=(
            "Enterprise multi-channel Grok assistant with RBAC, approvals, MCP, "
            "and tamper-evident audit logs."
        ),
    )
    app.state.orchestrator = runtime
    app.state.settings = cfg

    def authenticate(authorization: str | None = Header(default=None)) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or malformed Bearer token",
            )
        token = authorization.removeprefix("Bearer ").strip()
        entry = api_keys.get(token)
        if entry is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
            )
        allowed, retry_after = limiter.allow(f"{entry.tenant}:{entry.user_id}")
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )
        return Principal(
            user_id=entry.user_id,
            role=entry.role,
            tenant=entry.tenant,
            channel="api",
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        check = runtime.audit.verify_chain()
        if not check.valid:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Audit chain integrity failed at seq {check.broken_at_seq}",
            )
        return {
            "status": "ready",
            "audit_entries": check.checked_entries,
            "tools_registered": len(runtime.registry.list_specs()),
        }

    @app.get("/metrics")
    async def prometheus_metrics() -> Response:
        return Response(
            content=runtime.metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/v1/chat", response_model=AgentTurnResult)
    async def chat(
        body: ChatRequest,
        principal: Principal = Depends(authenticate),
    ) -> AgentTurnResult:
        return await runtime.handle_message(
            principal,
            body.message,
            thread_id=body.thread_id,
        )

    @app.get("/v1/approvals", response_model=list[ApprovalRequest])
    async def list_approvals(
        approval_status: ApprovalStatus | None = None,
        limit: int = 50,
        principal: Principal = Depends(authenticate),
    ) -> list[ApprovalRequest]:
        return runtime.approvals.list_requests(
            tenant=principal.tenant,
            status=approval_status,
            limit=max(1, min(limit, 200)),
        )

    @app.post("/v1/approvals/{approval_id}/approve", response_model=ApprovalRequest)
    async def approve_request(
        approval_id: str,
        body: ApprovalDecisionBody | None = None,
        principal: Principal = Depends(authenticate),
    ) -> ApprovalRequest:
        try:
            return await runtime.approve_and_execute(
                principal,
                approval_id,
                reason=(body.reason if body else ""),
            )
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except ApprovalError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.post("/v1/approvals/{approval_id}/deny", response_model=ApprovalRequest)
    async def deny_request(
        approval_id: str,
        body: ApprovalDecisionBody | None = None,
        principal: Principal = Depends(authenticate),
    ) -> ApprovalRequest:
        try:
            return await runtime.deny_request(
                principal,
                approval_id,
                reason=(body.reason if body else ""),
            )
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except ApprovalError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/v1/audit", response_model=list[AuditEntry])
    async def get_audit(
        limit: int = 50,
        principal: Principal = Depends(authenticate),
    ) -> list[AuditEntry]:
        tenant_filter = None if principal.role == "admin" else principal.tenant
        return runtime.audit.tail(limit=max(1, min(limit, 500)), tenant=tenant_filter)

    @app.get("/v1/audit/verify", response_model=AuditVerificationResult)
    async def verify_audit(
        principal: Principal = Depends(authenticate),
    ) -> AuditVerificationResult:
        _ = principal
        return runtime.audit.verify_chain()

    @app.post("/webhooks/slack/events")
    async def slack_events(
        request: Request,
        x_slack_request_timestamp: str | None = Header(default=None),
        x_slack_signature: str | None = Header(default=None),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        try:
            verify_slack_signature(
                signing_secret=cfg.slack_signing_secret,
                timestamp=x_slack_request_timestamp,
                signature=x_slack_signature,
                raw_body=raw_body,
            )
        except SlackSignatureError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

        payload: dict[str, Any] = json.loads(raw_body.decode("utf-8"))
        return await handle_slack_event(payload, runtime, cfg)

    @app.post("/webhooks/slack/actions")
    async def slack_actions(
        request: Request,
        x_slack_request_timestamp: str | None = Header(default=None),
        x_slack_signature: str | None = Header(default=None),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        try:
            verify_slack_signature(
                signing_secret=cfg.slack_signing_secret,
                timestamp=x_slack_request_timestamp,
                signature=x_slack_signature,
                raw_body=raw_body,
            )
        except SlackSignatureError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

        content_type = request.headers.get("content-type", "")
        if "application/x-www-form-urlencoded" in content_type:
            parsed = parse_qs(raw_body.decode("utf-8"))
            raw_payload = (parsed.get("payload") or ["{}"])[0]
            payload = json.loads(raw_payload)
        else:
            payload = json.loads(raw_body.decode("utf-8"))
        return await handle_slack_action(payload, runtime, cfg)

    return app

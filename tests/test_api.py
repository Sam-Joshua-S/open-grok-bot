"""Tests for FastAPI endpoints, Bearer auth, RBAC, audit, and sliding-window rate limiting."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from open_grok_bot.agent import build_runtime
from open_grok_bot.api.app import create_app
from open_grok_bot.config import load_settings
from open_grok_bot.metrics import MetricsRegistry

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_client(tmp_path: Path, *, rate_limit: int = 60) -> TestClient:
    settings = load_settings(
        data_dir=tmp_path / "data",
        docs_root=REPO_ROOT / "docs",
        rbac_policy_path=REPO_ROOT / "policies" / "rbac.example.yaml",
        use_mock_llm=True,
        rate_limit_requests=rate_limit,
        rate_limit_window_seconds=60,
    )
    runtime = build_runtime(settings, use_mock=True, metrics_registry=MetricsRegistry())
    app = create_app(settings=settings, orchestrator=runtime)
    return TestClient(app)


def test_api_health_auth_chat_approval_and_audit(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200

    # Unauthenticated request rejected
    assert client.post("/v1/chat", json={"message": "hi"}).status_code == 401

    op_headers = {"Authorization": "Bearer dev-operator-key"}
    ap_headers = {"Authorization": "Bearer dev-approver-key"}

    # Operator triggers approval-gated tool
    chat_resp = client.post(
        "/v1/chat",
        headers=op_headers,
        json={"message": "Create an incident ticket for cache failure"},
    )
    assert chat_resp.status_code == 200
    body = chat_resp.json()
    assert body["status"] == "pending_approval"
    approval_id = body["pending_approvals"][0]["id"]

    # Operator cannot approve (403)
    assert (
        client.post(f"/v1/approvals/{approval_id}/approve", headers=op_headers).status_code == 403
    )

    # Approver lists and approves
    listed = client.get("/v1/approvals", headers=ap_headers).json()
    assert any(item["id"] == approval_id for item in listed)

    approved = client.post(
        f"/v1/approvals/{approval_id}/approve",
        headers=ap_headers,
        json={"reason": "Approved via API"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"

    # Audit verify & Prometheus metrics
    verify = client.get("/v1/audit/verify", headers=ap_headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "grok_bot_requests_total" in metrics_resp.text


def test_api_sliding_window_rate_limit(tmp_path: Path) -> None:
    client = _make_client(tmp_path, rate_limit=2)
    headers = {"Authorization": "Bearer dev-operator-key"}

    assert client.get("/v1/audit/verify", headers=headers).status_code == 200
    assert client.get("/v1/audit/verify", headers=headers).status_code == 200
    limited = client.get("/v1/audit/verify", headers=headers)
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers

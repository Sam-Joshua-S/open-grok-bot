"""Tests for Slack HMAC-SHA256 verification, replay protection, events, and Block Kit actions."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from open_grok_bot.agent import build_runtime
from open_grok_bot.api.app import create_app
from open_grok_bot.config import load_settings
from open_grok_bot.metrics import MetricsRegistry

REPO_ROOT = Path(__file__).resolve().parents[1]
SIGNING_SECRET = "slack-test-signing-secret-xyz"


def _sign(body: bytes, *, ts: int | None = None, secret: str = SIGNING_SECRET) -> dict[str, str]:
    timestamp = str(int(time.time()) if ts is None else ts)
    basestring = f"v0:{timestamp}:{body.decode('utf-8')}".encode()
    sig = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    return {
        "X-Slack-Request-Timestamp": timestamp,
        "X-Slack-Signature": sig,
    }


def _make_slack_client(tmp_path: Path) -> TestClient:
    settings = load_settings(
        data_dir=tmp_path / "data",
        docs_root=REPO_ROOT / "docs",
        rbac_policy_path=REPO_ROOT / "policies" / "rbac.example.yaml",
        use_mock_llm=True,
        slack_signing_secret=SIGNING_SECRET,
    )
    runtime = build_runtime(settings, use_mock=True, metrics_registry=MetricsRegistry())
    return TestClient(create_app(settings=settings, orchestrator=runtime))


def test_slack_signature_rejection_and_replay_protection(tmp_path: Path) -> None:
    client = _make_slack_client(tmp_path)
    body = json.dumps({"type": "url_verification", "challenge": "abc123"}).encode("utf-8")

    # Bad signature -> 401
    bad_headers = _sign(body, secret="wrong-secret")
    assert (
        client.post("/webhooks/slack/events", content=body, headers=bad_headers).status_code == 401
    )

    # Stale timestamp (> 5 min old) -> 401
    stale_headers = _sign(body, ts=int(time.time()) - 600)
    assert (
        client.post("/webhooks/slack/events", content=body, headers=stale_headers).status_code
        == 401
    )

    # Valid url_verification -> 200
    ok_headers = _sign(body)
    resp = client.post("/webhooks/slack/events", content=body, headers=ok_headers)
    assert resp.status_code == 200
    assert resp.json() == {"challenge": "abc123"}


def test_slack_event_and_interactive_block_kit_approval(tmp_path: Path) -> None:
    client = _make_slack_client(tmp_path)

    event_payload = {
        "type": "event_callback",
        "event": {
            "type": "app_mention",
            "user": "U_ALICE",
            "channel": "C_OPS",
            "ts": "1730000000.000100",
            "text": "Create an incident ticket for queue backlog",
        },
    }
    raw_event = json.dumps(event_payload).encode("utf-8")
    resp = client.post(
        "/webhooks/slack/events",
        content=raw_event,
        headers={**_sign(raw_event), "Content-Type": "application/json"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "pending_approval"
    assert data["thread_id"] == "slack:C_OPS:1730000000.000100"
    assert "blocks" in data
    approval_id = data["blocks"][-1]["elements"][0]["value"]

    # Interactive Block Kit Approve button (form-encoded like Slack sends)
    action_payload = {
        "user": {"id": "U_BOB"},
        "actions": [{"action_id": "approve_request", "value": approval_id}],
    }
    form_body = urlencode({"payload": json.dumps(action_payload)}).encode("utf-8")
    action_resp = client.post(
        "/webhooks/slack/actions",
        content=form_body,
        headers={
            **_sign(form_body),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    assert action_resp.status_code == 200
    action_data = action_resp.json()
    assert action_data["ok"] is True
    assert action_data["status"] == "executed"

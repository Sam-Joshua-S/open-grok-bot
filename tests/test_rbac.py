"""Tests for fail-closed RBAC, tenant isolation, channel scoping, and overrides."""

from __future__ import annotations

from pathlib import Path

from open_grok_bot.security.rbac import Principal, RBACEngine

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "rbac.example.yaml"


def test_rbac_roles_and_explicit_denies() -> None:
    engine = RBACEngine.from_yaml(POLICY_PATH)

    viewer = Principal(user_id="v1", role="viewer", tenant="acme", channel="cli")
    assert engine.authorize_tool(viewer, "read_doc").allowed is True
    assert engine.authorize_tool(viewer, "create_incident_ticket").allowed is False
    assert engine.can_approve(viewer).allowed is False

    operator = Principal(user_id="op1", role="operator", tenant="acme", channel="slack")
    assert engine.authorize_tool(operator, "create_incident_ticket").allowed is True
    assert engine.authorize_tool(operator, "mcp:demo:echo").allowed is True
    assert engine.can_approve(operator).allowed is False

    approver = Principal(user_id="ap1", role="approver", tenant="acme", channel="api")
    assert engine.can_approve(approver).allowed is True

    admin = Principal(user_id="ad1", role="admin", tenant="acme", channel="api")
    assert engine.authorize_tool(admin, "anything_custom").allowed is True
    assert engine.can_approve(admin).allowed is True


def test_rbac_tenant_isolation_and_channel_restrictions() -> None:
    engine = RBACEngine.from_yaml(POLICY_PATH)

    # Unknown tenant fails closed
    stranger = Principal(user_id="u1", role="admin", tenant="unknown-corp", channel="cli")
    assert engine.authorize_tool(stranger, "read_doc").allowed is False

    # restricted-corp disables slack, denies run_maintenance_action, and overrides fetch_url
    restricted_slack = Principal(
        user_id="u2", role="operator", tenant="restricted-corp", channel="slack"
    )
    assert engine.authorize_tool(restricted_slack, "read_doc").allowed is False

    restricted_api = Principal(
        user_id="u2", role="operator", tenant="restricted-corp", channel="api"
    )
    assert engine.authorize_tool(restricted_api, "read_doc").allowed is True
    assert engine.authorize_tool(restricted_api, "fetch_url").allowed is False
    assert engine.authorize_tool(restricted_api, "run_maintenance_action").allowed is False

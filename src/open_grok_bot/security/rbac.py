"""Role-Based Access Control (RBAC) with tenant isolation and channel scoping."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

ChannelName = Literal["cli", "api", "slack"]


class Principal(BaseModel):
    """Authenticated caller identity."""

    user_id: str
    role: str
    tenant: str = "acme"
    channel: ChannelName = "cli"


class RbacDecision(BaseModel):
    """Result of an RBAC authorization check."""

    allowed: bool
    reason: str


class RolePolicy(BaseModel):
    """Tool permissions and approval privileges for a role."""

    allow_tools: list[str] = Field(default_factory=list)
    deny_tools: list[str] = Field(default_factory=list)
    can_approve: bool = False


class RoleOverride(BaseModel):
    """Tenant-specific overrides for a role."""

    allow_tools: list[str] = Field(default_factory=list)
    deny_tools: list[str] = Field(default_factory=list)


class TenantPolicy(BaseModel):
    """Tenant-level channel allowlist and tool deny rules."""

    allowed_channels: list[str] = Field(default_factory=lambda: ["cli", "api", "slack"])
    deny_tools: list[str] = Field(default_factory=list)
    role_overrides: dict[str, RoleOverride] = Field(default_factory=dict)


class RbacPolicy(BaseModel):
    """Root RBAC policy schema."""

    default_tenant: str = "acme"
    roles: dict[str, RolePolicy] = Field(default_factory=dict)
    tenants: dict[str, TenantPolicy] = Field(default_factory=dict)


def _matches_any(tool_name: str, patterns: list[str]) -> bool:
    return any(fnmatch(tool_name, pat) for pat in patterns)


def default_rbac_policy() -> RbacPolicy:
    """Return a secure default RBAC policy when no YAML file is provided."""
    return RbacPolicy(
        default_tenant="acme",
        roles={
            "viewer": RolePolicy(
                allow_tools=["read_doc", "fetch_url"],
                deny_tools=["create_incident_ticket", "run_maintenance_action"],
                can_approve=False,
            ),
            "operator": RolePolicy(
                allow_tools=[
                    "read_doc",
                    "fetch_url",
                    "create_incident_ticket",
                    "run_maintenance_action",
                    "mcp:*",
                ],
                deny_tools=[],
                can_approve=False,
            ),
            "approver": RolePolicy(
                allow_tools=["read_doc", "fetch_url", "create_incident_ticket"],
                deny_tools=[],
                can_approve=True,
            ),
            "admin": RolePolicy(
                allow_tools=["*"],
                deny_tools=[],
                can_approve=True,
            ),
        },
        tenants={
            "acme": TenantPolicy(allowed_channels=["cli", "api", "slack"]),
        },
    )


class RBACEngine:
    """Evaluates fail-closed RBAC policies for tool calls and approvals."""

    def __init__(self, policy: RbacPolicy) -> None:
        self.policy = policy

    @classmethod
    def from_yaml(cls, path: Path) -> RBACEngine:
        """Load RBAC policy from a YAML file, falling back to defaults if absent."""
        if not path.exists():
            return cls(default_rbac_policy())
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls(RbacPolicy.model_validate(raw))

    def authorize_tool(self, principal: Principal, tool_name: str) -> RbacDecision:
        """Check whether principal is permitted to invoke tool_name."""
        tenant_policy = self.policy.tenants.get(principal.tenant)
        if tenant_policy is None:
            return RbacDecision(
                allowed=False,
                reason=f"Unknown tenant: {principal.tenant!r}",
            )

        if principal.channel not in tenant_policy.allowed_channels:
            return RbacDecision(
                allowed=False,
                reason=(
                    f"Channel {principal.channel!r} is not enabled for tenant {principal.tenant!r}"
                ),
            )

        role_policy = self.policy.roles.get(principal.role)
        if role_policy is None:
            return RbacDecision(
                allowed=False,
                reason=f"Unknown role: {principal.role!r}",
            )

        override = tenant_policy.role_overrides.get(principal.role, RoleOverride())

        # Explicit denies always win
        if _matches_any(tool_name, tenant_policy.deny_tools):
            return RbacDecision(
                allowed=False,
                reason=f"Tool {tool_name!r} is denied by tenant {principal.tenant!r}",
            )
        if _matches_any(tool_name, override.deny_tools):
            return RbacDecision(
                allowed=False,
                reason=(
                    f"Tool {tool_name!r} is denied for role {principal.role!r} "
                    f"in tenant {principal.tenant!r}"
                ),
            )
        if _matches_any(tool_name, role_policy.deny_tools):
            return RbacDecision(
                allowed=False,
                reason=f"Tool {tool_name!r} is explicitly denied for role {principal.role!r}",
            )

        allowed_patterns = [*role_policy.allow_tools, *override.allow_tools]
        if _matches_any(tool_name, allowed_patterns):
            return RbacDecision(
                allowed=True,
                reason=f"Allowed by role {principal.role!r} in tenant {principal.tenant!r}",
            )

        return RbacDecision(
            allowed=False,
            reason=f"Tool {tool_name!r} is not allowed for role {principal.role!r}",
        )

    def can_approve(self, principal: Principal) -> RbacDecision:
        """Check whether principal is allowed to approve or deny pending requests."""
        tenant_policy = self.policy.tenants.get(principal.tenant)
        if tenant_policy is None:
            return RbacDecision(
                allowed=False,
                reason=f"Unknown tenant: {principal.tenant!r}",
            )
        if principal.channel not in tenant_policy.allowed_channels:
            return RbacDecision(
                allowed=False,
                reason=(
                    f"Channel {principal.channel!r} is not enabled for tenant {principal.tenant!r}"
                ),
            )
        role_policy = self.policy.roles.get(principal.role)
        if role_policy is None or not role_policy.can_approve:
            return RbacDecision(
                allowed=False,
                reason=f"Role {principal.role!r} does not have approval privileges",
            )
        return RbacDecision(
            allowed=True,
            reason=f"Role {principal.role!r} may approve requests in tenant {principal.tenant!r}",
        )

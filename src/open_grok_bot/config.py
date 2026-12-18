"""Typed application configuration loaded from YAML and environment variables."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ApiKeyEntry(BaseModel):
    """Maps a Bearer API key to an authenticated identity."""

    key: str
    tenant: str
    user_id: str
    role: str


class Settings(BaseSettings):
    """Application settings with GROK_BOT_ environment prefix."""

    model_config = SettingsConfigDict(
        env_prefix="GROK_BOT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # xAI Grok LLM
    xai_api_key: str = Field(default="", repr=False)
    xai_base_url: str = "https://api.x.ai/v1"
    xai_model: str = "grok-4"
    xai_timeout_seconds: float = 30.0
    xai_max_retries: int = 2
    use_mock_llm: bool = False

    # Agent loop limits
    max_agent_steps: int = 8
    max_token_budget: int = 32_000
    tool_timeout_seconds: float = 15.0
    tool_max_output_chars: int = 8_000

    # Storage
    data_dir: Path = Path("./data")
    audit_jsonl_path: Path | None = None

    # Security & Governance
    rbac_policy_path: Path = Path("./policies/rbac.example.yaml")
    approval_ttl_seconds: int = 900
    separation_of_duties: bool = True
    docs_root: Path = Path("./docs")

    # API & Rate Limiting
    api_host: str = "127.0.0.1"
    api_port: int = 8080
    api_keys: str = (
        "dev-operator-key:acme:alice:operator,"
        "dev-approver-key:acme:bob:approver,"
        "dev-admin-key:acme:carol:admin"
    )
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    # Slack
    slack_signing_secret: str = Field(default="", repr=False)
    slack_bot_token: str = Field(default="", repr=False)
    slack_default_tenant: str = "acme"
    slack_default_role: str = "operator"

    # MCP
    mcp_allowed_commands: str = "python,python3,node,npx,uvx"

    # Observability
    log_level: str = "INFO"

    @property
    def sqlite_path(self) -> Path:
        return self.data_dir / "open_grok_bot.db"

    def parsed_api_keys(self) -> dict[str, ApiKeyEntry]:
        """Parse comma-separated key:tenant:user_id:role entries."""
        result: dict[str, ApiKeyEntry] = {}
        for raw in self.api_keys.split(","):
            entry = raw.strip()
            if not entry:
                continue
            parts = entry.split(":")
            if len(parts) != 4:
                continue
            key, tenant, user_id, role = (p.strip() for p in parts)
            if key and tenant and user_id and role:
                result[key] = ApiKeyEntry(
                    key=key,
                    tenant=tenant,
                    user_id=user_id,
                    role=role,
                )
        return result

    def allowed_mcp_commands_set(self) -> frozenset[str]:
        """Return the set of allowed base executables for stdio MCP servers."""
        return frozenset(cmd.strip() for cmd in self.mcp_allowed_commands.split(",") if cmd.strip())


def load_settings(yaml_path: Path | None = None, **overrides: Any) -> Settings:
    """Load settings from optional YAML file, environment variables, and explicit overrides."""
    yaml_values: dict[str, Any] = {}
    if yaml_path is not None and yaml_path.exists():
        loaded = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            yaml_values = loaded
    merged: dict[str, Any] = {**yaml_values, **overrides}
    return Settings(**merged)

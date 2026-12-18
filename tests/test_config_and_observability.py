"""Tests for config loading, structured JSON logging, and Prometheus metrics."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from open_grok_bot.config import load_settings
from open_grok_bot.logging import JsonFormatter, new_correlation_id
from open_grok_bot.metrics import MetricsRegistry


def test_load_settings_from_yaml_and_overrides(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "xai_model: grok-3-mini\napproval_ttl_seconds: 120\n",
        encoding="utf-8",
    )
    settings = load_settings(yaml_path=cfg_file, data_dir=tmp_path / "data")
    assert settings.xai_model == "grok-3-mini"
    assert settings.approval_ttl_seconds == 120
    assert settings.sqlite_path == tmp_path / "data" / "open_grok_bot.db"

    parsed = settings.parsed_api_keys()
    assert "dev-operator-key" in parsed
    assert parsed["dev-operator-key"].role == "operator"


def test_json_formatter_includes_correlation_id_and_redacts_secrets() -> None:
    cid = new_correlation_id()
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="open_grok_bot.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Using key xai-supersecretvalue123456 and Bearer tok_abcdef123456",
        args=(),
        exc_info=None,
    )
    record.token_leak = "ghp_1234567890abcdefghijklmnop"
    rendered = json.loads(formatter.format(record))
    assert rendered["correlation_id"] == cid
    assert "xai-supersecretvalue123456" not in rendered["message"]
    assert "tok_abcdef123456" not in rendered["message"]
    assert "[REDACTED]" in rendered["message"]
    assert rendered["extra"]["token_leak"] == "[REDACTED]"


def test_metrics_registry_renders_prometheus_format() -> None:
    reg = MetricsRegistry()
    reg.inc("grok_bot_requests_total", channel="api", tenant="acme")
    reg.inc("grok_bot_requests_total", amount=2, channel="api", tenant="acme")
    reg.inc("grok_bot_llm_tokens_total", amount=42, model="grok-4")

    assert reg.get("grok_bot_requests_total", channel="api", tenant="acme") == 3
    text = reg.render_prometheus()
    assert "# TYPE grok_bot_requests_total counter" in text
    assert 'grok_bot_requests_total{channel="api",tenant="acme"} 3' in text
    assert 'grok_bot_llm_tokens_total{model="grok-4"} 42' in text

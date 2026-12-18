"""Lightweight Prometheus-format metrics registry."""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import ClassVar


class MetricsRegistry:
    """Thread-safe counter registry rendering Prometheus text exposition format."""

    _HELP: ClassVar[dict[str, str]] = {
        "grok_bot_requests_total": "Total incoming requests processed by Open Grok Bot.",
        "grok_bot_tool_calls_total": "Total tool invocations attempted.",
        "grok_bot_approvals_total": "Total approval workflow state transitions.",
        "grok_bot_denials_total": "Total RBAC or approval denials.",
        "grok_bot_llm_tokens_total": "Total LLM tokens consumed.",
        "grok_bot_errors_total": "Total runtime errors encountered.",
    }

    @staticmethod
    def _escape(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"')

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], int]] = defaultdict(
            lambda: defaultdict(int)
        )

    def inc(self, name: str, amount: int = 1, **labels: str) -> None:
        """Increment a named counter with optional label key-value pairs."""
        key = tuple(sorted((str(k), str(v)) for k, v in labels.items()))
        with self._lock:
            self._counters[name][key] += amount

    def get(self, name: str, **labels: str) -> int:
        """Read the current value of a counter for the given labels."""
        key = tuple(sorted((str(k), str(v)) for k, v in labels.items()))
        with self._lock:
            return self._counters[name].get(key, 0)

    def reset(self) -> None:
        """Reset all counters (useful in tests)."""
        with self._lock:
            self._counters.clear()

    def render_prometheus(self) -> str:
        """Render all counters in Prometheus text format 0.0.4."""
        lines: list[str] = []
        with self._lock:
            metric_names = sorted(set(self._HELP.keys()) | set(self._counters.keys()))
            for name in metric_names:
                help_text = self._HELP.get(name, f"Counter {name}.")
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} counter")
                series = self._counters.get(name, {})
                for label_tuple, value in sorted(series.items()):
                    if label_tuple:
                        rendered_labels = ",".join(
                            f'{k}="{self._escape(v)}"' for k, v in label_tuple
                        )
                        lines.append(f"{name}{{{rendered_labels}}} {value}")
                    else:
                        lines.append(f"{name} {value}")
        return "\n".join(lines) + "\n"


metrics = MetricsRegistry()

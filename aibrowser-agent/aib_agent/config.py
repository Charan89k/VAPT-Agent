"""Settings + run-context loading."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def _load_yaml(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {}
    with p.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


@dataclass
class Settings:
    raw: dict[str, Any] = field(default_factory=dict)
    root: Path = field(default_factory=Path.cwd)

    @classmethod
    def load(cls, path: str | Path = "config/settings.yaml") -> "Settings":
        p = Path(path)
        return cls(raw=_load_yaml(p), root=p.resolve().parent.parent if p.exists() else Path.cwd())

    def get(self, *keys: str, default: Any = None) -> Any:
        cur: Any = self.raw
        for k in keys:
            if not isinstance(cur, dict) or k not in cur:
                return default
            cur = cur[k]
        return cur

    @property
    def organisation(self) -> str:
        return self.get("organisation", default="Truth Labs International")

    @property
    def tool_registry_path(self) -> str:
        return self.get("paths", "tool_registry", default="config/tool_registry.yaml")

    @property
    def cvss_local_defaults(self) -> dict[str, str]:
        return self.get("cvss", "local_app_defaults", default={}) or {}

    @property
    def orchestrator_mode(self) -> str:
        return self.get("orchestrator", "mode", default="auto")

    @property
    def model(self) -> str:
        return self.get("orchestrator", "model", default="claude-opus-4-8")

    @property
    def max_steps(self) -> int:
        return int(self.get("orchestrator", "max_steps", default=40))


def claude_available() -> bool:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return False
    try:
        import anthropic  # noqa: F401
        return True
    except Exception:
        return False

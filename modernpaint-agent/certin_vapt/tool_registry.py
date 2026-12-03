"""Load the structured tool registry and select applicable tools."""
from __future__ import annotations

import platform
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass
class Tool:
    name: str
    spec: dict[str, Any]

    @property
    def exe(self) -> str:
        return self.spec.get("exe", self.name)

    @property
    def path_override(self) -> str:
        return self.spec.get("path", "")

    @property
    def category(self) -> str:
        return self.spec.get("category", "misc")

    @property
    def os(self) -> list[str]:
        return self.spec.get("os", [])

    @property
    def exe_types(self) -> list[str]:
        return self.spec.get("exe_types", ["any"])

    @property
    def risk(self) -> str:
        return self.spec.get("risk", "low")

    @property
    def privileges(self) -> str:
        return self.spec.get("privileges", "user")

    @property
    def approval(self) -> str:
        return self.spec.get("approval", "auto")

    @property
    def max_runtime_s(self) -> int:
        return int(self.spec.get("max_runtime_s", 300))

    @property
    def install_hint(self) -> str:
        return self.spec.get("install_hint", "")

    @property
    def templates(self) -> dict[str, list[str]]:
        return self.spec.get("templates", {})

    def resolve_exe(self) -> str | None:
        """Absolute path to the executable, or None if not installed."""
        if self.path_override and Path(self.path_override).exists():
            return self.path_override
        return shutil.which(self.exe)

    @property
    def installed(self) -> bool:
        return self.resolve_exe() is not None

    def applies_to(self, target_type: str, host_os: str | None = None) -> bool:
        host_os = (host_os or platform.system()).lower()
        if self.os and host_os not in [o.lower() for o in self.os]:
            return False
        types = [t.lower() for t in self.exe_types]
        return "any" in types or target_type.lower() in types


class ToolRegistry:
    def __init__(self, tools: dict[str, Tool]):
        self.tools = tools

    @classmethod
    def load(cls, path: str | Path) -> "ToolRegistry":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        tools = {name: Tool(name, spec) for name, spec in (data.get("tools", {}) or {}).items()}
        return cls(tools)

    def get(self, name: str) -> Tool | None:
        return self.tools.get(name)

    def select(self, target_type: str, category: str | None = None,
               installed_only: bool = False) -> list[Tool]:
        out = []
        for t in self.tools.values():
            if not t.applies_to(target_type):
                continue
            if category and t.category != category:
                continue
            if installed_only and not t.installed:
                continue
            out.append(t)
        return out

    def capability_report(self, target_type: str) -> list[dict[str, Any]]:
        rows = []
        for t in self.select(target_type):
            rows.append({
                "tool": t.name,
                "category": t.category,
                "risk": t.risk,
                "approval": t.approval,
                "installed": t.installed,
                "install_hint": "" if t.installed else t.install_hint,
            })
        return rows

"""Loads and validates tools.yaml.

The orchestrator (Claude) is only ever allowed to reference a tool BY NAME
from this registry. It must never be allowed to hand the broker a raw shell
command. This module is the single source of truth for what a tool call
is allowed to look like.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

from config import TOOLS_YAML_PATH


@dataclass
class ToolDef:
    name: str
    phase: str
    description: str
    command_template: str
    params: list[str]
    os: str
    risk: str  # low | medium | high
    approval: bool
    timeout_seconds: int
    output_format: str
    required_binary: str | None = None
    condition: str | None = None
    scope_restriction: str | None = None

    @property
    def requires_approval(self) -> bool:
        # High-risk tools always require approval, regardless of the YAML flag.
        return self.approval or self.risk == "high"


class ToolRegistry:
    def __init__(self, path=TOOLS_YAML_PATH):
        self._tools: dict[str, ToolDef] = {}
        self._load(path)

    def _load(self, path) -> None:
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f)

        for phase, tool_list in raw.items():
            for entry in tool_list:
                name = entry["name"]
                if name in self._tools:
                    raise ValueError(f"Duplicate tool name in registry: {name}")
                self._tools[name] = ToolDef(
                    name=name,
                    phase=phase,
                    description=entry["description"],
                    command_template=entry["command_template"],
                    params=entry.get("params", []),
                    os=entry.get("os", "windows"),
                    risk=entry.get("risk", "medium"),
                    approval=entry.get("approval", False),
                    timeout_seconds=entry.get("timeout_seconds", 60),
                    output_format=entry.get("output_format", "text"),
                    required_binary=entry.get("required_binary"),
                    condition=entry.get("condition"),
                    scope_restriction=entry.get("scope_restriction"),
                )

    def get(self, name: str) -> ToolDef:
        if name not in self._tools:
            raise KeyError(
                f"'{name}' is not in the tool registry. The orchestrator may only "
                f"select from: {sorted(self._tools)}"
            )
        return self._tools[name]

    def list_for_phase(self, phase: str) -> list[ToolDef]:
        return [t for t in self._tools.values() if t.phase == phase]

    def all_names(self) -> list[str]:
        return sorted(self._tools)


_PARAM_TOKEN = re.compile(r"\{(\w+)\}")
# Values are pasted into a shell=True command (cmd.exe -> PowerShell). These break
# out of its quoting; some values (file names in the app's dirs) are app-controlled.
_UNSAFE_VALUE = re.compile(r"""['"`$%&|;<>^\r\n]""")


def validate_params(tool: ToolDef, params: dict) -> None:
    """Raise if params don't match exactly what the template needs.

    This is deliberately strict: an unexpected extra param, or a missing one,
    is refused rather than silently ignored - the orchestrator should never
    be able to smuggle something unplanned into a command.
    """
    required = set(tool.params)
    given = set(params)
    if required != given:
        missing = required - given
        extra = given - required
        raise ValueError(
            f"Param mismatch for tool '{tool.name}': missing={missing}, unexpected={extra}"
        )

    for name, value in params.items():
        if _UNSAFE_VALUE.search(str(value)):
            raise ValueError(
                f"Param '{name}' for tool '{tool.name}' contains a shell metacharacter; "
                f"refusing to run it: {value!r}"
            )

    template_tokens = set(_PARAM_TOKEN.findall(tool.command_template))
    if template_tokens != required:
        raise ValueError(
            f"tools.yaml inconsistency for '{tool.name}': declared params {required} "
            f"don't match template placeholders {template_tokens}"
        )

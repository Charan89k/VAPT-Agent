"""Tool execution broker.

The broker is the ONLY component that runs external commands. It:
  * enforces the scope approval gate,
  * executes only registry templates (list-form argv, never a shell string),
  * rejects shell metacharacters in rendered arguments,
  * applies a hard timeout,
  * captures stdout/stderr + declared artifacts as evidence,
  * degrades gracefully to status='skipped' when a tool is not installed.

This separation (Claude plans, broker executes) is the central safety property
from the Security AI Agents design.
"""
from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from .models import ToolRun
from .scope import ScopePolicy
from .tool_registry import Tool, ToolRegistry
from .util import write_text

# Approval callback: (tool, gate, argv) -> bool. Default denies gated actions
# in non-interactive mode (safe default). The agent wires an explicit policy.
ApprovalFn = Callable[[Tool, str, list[str]], bool]

_SHELL_META = set(";|&$`><\n\r")


def _render(template: list[str], params: dict[str, str]) -> list[str]:
    argv: list[str] = []
    for tok in template:
        try:
            rendered = tok.format(**params)
        except KeyError as exc:
            raise ValueError(f"missing template parameter {exc} for token {tok!r}")
        if any(c in _SHELL_META for c in rendered):
            raise ValueError(f"refusing argument with shell metacharacters: {rendered!r}")
        argv.append(rendered)
    return argv


class Broker:
    def __init__(self, registry: ToolRegistry, scope: ScopePolicy,
                 run_dir: str | Path, approval_fn: ApprovalFn | None = None,
                 store=None):
        self.registry = registry
        self.scope = scope
        self.run_dir = Path(run_dir)
        self.tool_out = self.run_dir / "tool_output"
        self.tool_out.mkdir(parents=True, exist_ok=True)
        self.approval_fn = approval_fn or (lambda t, g, a: False)
        self.store = store

    def run(self, tool_name: str, template_name: str, params: dict[str, str] | None = None) -> ToolRun:
        params = params or {}
        tool = self.registry.get(tool_name)
        if tool is None:
            return self._persist(ToolRun(tool_name, template_name, [], "error",
                                         note="unknown tool"))
        template = tool.templates.get(template_name)
        if template is None:
            return self._persist(ToolRun(tool_name, template_name, [], "error",
                                         note="unknown template"))

        # 1) approval gate
        gate = self.scope.gate_for(tool.risk, tool.privileges, tool.approval)
        try:
            argv = _render(template, params)
        except ValueError as exc:
            return self._persist(ToolRun(tool_name, template_name, [], "denied", note=str(exc)))

        if gate.requires_approval and not self.approval_fn(tool, gate.gate, argv):
            return self._persist(ToolRun(tool_name, template_name, argv, "denied",
                                         note=f"approval '{gate.gate}' not granted"))

        # 2) capability check (graceful degradation)
        exe = tool.resolve_exe()
        if exe is None:
            return self._persist(ToolRun(tool_name, template_name, argv, "skipped",
                                         note=f"not installed ({tool.install_hint})"))
        argv[0] = exe

        # 3) execute with timeout + evidence capture
        run = ToolRun(tool_name, template_name, argv, "ok")
        t0 = time.time()
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=tool.max_runtime_s,
                cwd=str(self.run_dir), shell=False,
            )
            run.exit_code = proc.returncode
            run.stdout_path = self._write(f"{run.id}.stdout.txt", proc.stdout)
            run.stderr_path = self._write(f"{run.id}.stderr.txt", proc.stderr)
            if proc.returncode != 0:
                run.status = "error"
                run.note = f"exit code {proc.returncode}"
        except subprocess.TimeoutExpired:
            run.status = "timeout"
            run.note = f"exceeded {tool.max_runtime_s}s"
        except Exception as exc:  # pragma: no cover - defensive
            run.status = "error"
            run.note = repr(exc)
        run.duration_s = round(time.time() - t0, 3)

        # declared file artifacts
        for key in ("out_file", "out_dir", "project_dir", "backing_file"):
            if key in params:
                ap = Path(params[key])
                if ap.exists():
                    run.artifacts.append(str(ap))
        return self._persist(run)

    def _write(self, name: str, content: str) -> str:
        return write_text(self.tool_out / name, content or "")

    def _persist(self, run: ToolRun) -> ToolRun:
        if self.store is not None:
            self.store.save_tool_run(run)
        return run

"""The tool broker: the ONLY component that actually executes anything.

Claude (the orchestrator) proposes a tool name + params. This module:
  1. Looks the tool up in the registry (never trusts a free-form command).
  2. Validates params strictly.
  3. Enforces the approval gate for medium/high-risk tools.
  4. Validates network-scope restrictions (nmap/wireshark) against the
     CURRENT TARGET's authorised testbed IP list before building the command.
  5. Builds the final command by substituting params into the template.
  6. Executes it with a timeout, captures stdout/stderr/exit code/duration.
  7. Writes the raw output to the target's 10_Tool_Outputs/ and a row to
     tool_runs.

This separation exists so the orchestrator can never run an unsuitable
command with unrestricted access, per the project's architecture (see
CLAUDE.md Section 4). It is target-agnostic: every target-specific path or
scope rule comes from the `target` (config.Target) passed in, not from
module-level constants - so the same broker runs against ModernPaint today
and AI Browser (or anything else) later without modification.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from broker.registry import ToolDef, ToolRegistry, validate_params
from config import Target
from logging_setup import get_logger, log_event

_log = get_logger(__name__)


class ApprovalRequired(Exception):
    """Raised when a tool needs human sign-off before it can run.

    The caller (orchestrator or a human-facing CLI) should catch this,
    present the proposed command to a human, and only re-call execute_tool
    with approved=True once they say yes.
    """


class ScopeViolation(Exception):
    """Raised when a network-scope tool targets something not on the
    current target's authorised testbed IP list. Must never be bypassed."""


def _check_scope(tool: ToolDef, params: dict, target: Target) -> None:
    if not tool.scope_restriction:
        return
    ip = params.get("authorised_testbed_ip")
    if ip is None:
        return
    if not target.authorised_testbed_ips:
        raise ScopeViolation(
            f"targets/{target.target_id}.yaml has no authorised_testbed_ips set - "
            f"confirm the approved testbed IP(s) before any network-scope tool can run."
        )
    if ip not in target.authorised_testbed_ips:
        raise ScopeViolation(
            f"'{ip}' is not in {target.target_id}'s authorised_testbed_ips="
            f"{target.authorised_testbed_ips}. Refusing."
        )


def execute_tool(
    tool_name: str,
    params: dict,
    db_conn: sqlite3.Connection,
    registry: ToolRegistry,
    target: Target,
    approved: bool = False,
) -> dict:
    """Execute a registered tool against `target` and record it.

    Raises ApprovalRequired if the tool needs sign-off and approved=False.
    Raises ScopeViolation if a network-scope param isn't authorised for this target.
    """
    tool = registry.get(tool_name)

    # A tool can be gated to one technology branch (e.g. ilspy_decompile only
    # applies once recon confirms .NET). Skip silently-wrong calls early.
    if tool.condition:
        expected = tool.condition.split("==")[-1].strip().strip("'\"")
        if target.technology != "unknown" and target.technology != expected:
            raise ValueError(
                f"Tool '{tool.name}' requires technology={expected}, "
                f"but target '{target.target_id}' is '{target.technology}'."
            )

    validate_params(tool, params)
    _check_scope(tool, params, target)

    if tool.requires_approval and not approved:
        raise ApprovalRequired(
            f"Tool '{tool.name}' (risk={tool.risk}) requires human approval before execution."
        )

    # Explicit placeholder substitution, NOT str.format: templates contain literal
    # PowerShell braces (e.g. Where-Object {$_.Path -like ...}) that .format() rejects.
    # validate_params has already confirmed params exactly match the tool's declared set.
    command = tool.command_template
    for _name, _value in params.items():
        command = command.replace("{" + _name + "}", str(_value))

    start = datetime.now(timezone.utc)
    cur = db_conn.execute(
        "INSERT INTO tool_runs (tool_name, phase, command, params_json, start_time, approved_by) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            tool.name,
            tool.phase,
            command,
            json.dumps(params),
            start.isoformat(),
            "human" if approved else None,
        ),
    )
    run_id = cur.lastrowid
    db_conn.commit()

    exit_code, stdout, stderr = _run_with_retry(command, tool)

    end = datetime.now(timezone.utc)
    output_path = _save_raw_output(run_id, tool, stdout, stderr, target)

    db_conn.execute(
        "UPDATE tool_runs SET end_time = ?, exit_code = ?, raw_output_path = ? WHERE run_id = ?",
        (end.isoformat(), exit_code, str(output_path), run_id),
    )
    db_conn.commit()

    log_event(_log, "tool_run", run_id=run_id, tool=tool.name, phase=tool.phase,
              risk=tool.risk, exit_code=exit_code, approved_by="human" if approved else None,
              duration_s=round((end - start).total_seconds(), 2), params=json.dumps(params))

    return {
        "run_id": run_id,
        "tool_name": tool.name,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "duration_seconds": (end - start).total_seconds(),
        "raw_output_path": str(output_path),
    }


_MAX_ATTEMPTS = 3  # transient OSError (e.g. a flaky spawn) is retried; a non-zero exit is NOT


def _run_with_retry(command: str, tool: ToolDef) -> tuple[int, str, str]:
    """Run the command, retrying only TRANSIENT spawn failures (OSError) with backoff.
    A timeout or a non-zero exit is a real result, recorded as-is, never retried. If
    every attempt fails to even spawn, a failed tool_run is recorded, not a crash."""
    import time

    last_err = ""
    for attempt in range(1, _MAX_ATTEMPTS + 1):
        try:
            proc = subprocess.run(
                command,
                shell=True,  # tools.yaml templates are trusted, author-controlled strings;
                             # params are validated against an exact-match set before substitution
                capture_output=True,
                text=True,
                timeout=tool.timeout_seconds,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as e:
            stdout = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            return -1, stdout, f"TIMEOUT after {tool.timeout_seconds}s: {e}"
        except OSError as e:
            last_err = f"{type(e).__name__}: {e}"
            log_event(_log, "tool_spawn_retry", tool=tool.name, attempt=attempt, error=last_err)
            if attempt < _MAX_ATTEMPTS:
                time.sleep(0.5 * attempt)
    return -1, "", f"SPAWN FAILED after {_MAX_ATTEMPTS} attempts: {last_err}"


def _save_raw_output(run_id: int, tool: ToolDef, stdout: str, stderr: str, target: Target) -> Path:
    out_dir = target.folders["tool_outputs"]
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"run_{run_id:04d}_{tool.name}.log"
    out_path.write_text(
        f"=== TARGET: {target.target_id} | TOOL: {tool.name} | PHASE: {tool.phase} ===\n\n"
        f"--- STDOUT ---\n{stdout}\n\n--- STDERR ---\n{stderr}\n",
        encoding="utf-8",
    )
    return out_path

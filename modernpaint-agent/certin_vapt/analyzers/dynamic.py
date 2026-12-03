"""Dynamic analysis — runtime behaviour monitoring.

Dynamic testing requires executing the target and is gated (Procmon/WinDbg are
'manual' approval, admin, high-risk). In non-interactive runs these are denied
by policy; the agent records that dynamic analysis was *planned* and what it
would capture, so the report reflects intended coverage without executing
untrusted code unattended.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    # These return status='denied' or 'skipped' unless an approval policy and the
    # tools are present; the tool_runs are retained for the methodology/evidence trail.
    backing = str(ctx.broker.run_dir / "procmon_capture.pml")
    ctx.broker.run("procmon", "capture", {"out_file": backing})
    # No findings are asserted from dynamic analysis without a validated reproduction.
    return []

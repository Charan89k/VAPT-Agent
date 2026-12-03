"""Coverage report — SEPARATE from the findings report.

Documents what was assessed, what is a gap, what is blocked, and what needs a
human/GUI/dynamic step. Never contains findings or contributes to the count.
"""
from __future__ import annotations

import time
from pathlib import Path

from ..util import write_text

_ORDER = ["covered", "partial", "gap", "manual-required", "blocked"]
_LABEL = {"covered": "✅ Covered", "partial": "🟡 Partial", "gap": "⚠️ Gap",
          "manual-required": "🧑 Manual required", "blocked": "⛔ Blocked"}


def render_coverage_md(coverage, meta) -> str:
    gen = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())
    items = sorted(coverage.items, key=lambda i: (_ORDER.index(i.status) if i.status in _ORDER else 9,
                                                   i.component, i.area))
    L = ["# AI Browser Assessment — Coverage Report",
         f"_Generated {gen}. Coverage is tracked separately from findings and never counted as findings._\n",
         "## Summary"]
    summ = coverage.summary()
    L.append("| Status | Count |")
    L.append("|---|---|")
    for s in _ORDER:
        if s in summ:
            L.append(f"| {_LABEL[s]} | {summ[s]} |")
    L.append(f"| **Total coverage records** | **{len(items)}** |\n")
    L.append("## Detail")
    L.append("| Status | Component | Area | Detail | Required step to close |")
    L.append("|---|---|---|---|---|")
    for i in items:
        L.append(f"| {_LABEL.get(i.status, i.status)} | {i.component} | {i.area} | {i.detail or '—'} | {i.required_step or '—'} |")
    L.append("")
    return "\n".join(L)


def render_coverage(coverage, meta, out_dir) -> str:
    out = Path(out_dir)
    stem = meta.get("testbed", "AIBrowser").replace(" ", "_")
    return write_text(out / f"Coverage_{stem}.md", render_coverage_md(coverage, meta))

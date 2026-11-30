"""Static vs Dynamic coverage summary.

Two things, both printed and written to
11_Final_Report/coverage_static_vs_dynamic.{md,json}:

1. CAPABILITY AUDIT (Part 1) - every check the agent runs, classified Static
   (examines the binary without running it) or Dynamic (requires the app running
   and observes real behaviour), with an honest "executes end-to-end?" +
   "writes evidence into the findings DB?" column.

2. PER-CATEGORY COVERAGE (Part 3) - for each vulnerability category present in
   the findings DB, whether it is backed by STATIC evidence, DYNAMIC (live
   runtime) evidence, or both. Dynamic evidence is any row captured against the
   live loopback server (url http://127.0.0.1:...), a ProcMon runtime capture, or
   a desktop runtime observation; everything else counts as static.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from config import load_target
from db import get_connection

# Part 1 audit: the agent's capabilities. end_to_end/evidence reflect the code as
# wired in orchestrator.orchestrator after the dynamic-stage build.
CAPABILITIES = [
    # name, kind, module, executes_end_to_end, writes_evidence_or_findings
    ("DIE / packer+format ID", "static", "phase2_static", True, "raw file"),
    ("FLOSS / Ghidra / strings", "static", "phase2_static", True, "raw file"),
    ("PE / sigcheck / imports", "static", "phase2_static", True, "raw file"),
    ("list_app_files discovery", "static", "phase1_discovery", True, "raw file"),
    ("dependency scan (OWASP DC/NVD)", "static", "phase7_dependency", True, "finding"),
    ("hardcoded-secrets (live-binary strings)", "static", "phase_dynamic.verify", True, "finding+evidence"),
    ("launch app + wait for loopback server", "dynamic", "phase_dynamic.launch_and_wait", True, "base URL recorded"),
    ("live /api control verification (6 controls)", "dynamic", "phase_dynamic.verify_all", True, "finding+evidence"),
    ("ProcMon runtime capture + parse", "dynamic", "phase3_dynamic (via phase_dynamic --approve)", True, "finding+evidence(.csv)"),
    ("MP-DYN input-handling battery", "dynamic", "phase3_dynamic (via phase_dynamic --approve)", True, "finding"),
    ("DLL search-order (host runtime)", "dynamic", "phase_dll_hijack / Evidence_08", True, "finding+evidence"),
    ("wide-scan web tools (curl/ffuf/nikto)", "dynamic", "phase_wide_scan", True, "raw file (needs server up)"),
]

# which finding_ids are proven primarily by a dynamic runtime check
DYNAMIC_FINDINGS = {
    "modernpaint-BROKEN-ACCESS-ADMIN", "modernpaint-CREDITS-REFUND-LOGIC",
    "modernpaint-WEAK-PASSWORD-POLICY", "modernpaint-LICENSE-CLIENT-TRUST",
    "modernpaint-WEAK-TOKEN-AUTH", "modernpaint-API-PLAINTEXT-DISCLOSURE",
    "modernpaint-DLL-HIJACK-RUNTIME",
}


def _evidence_source(url: str | None, desc: str) -> str:
    d = (desc or "").lower()
    u = (url or "")
    if u.startswith("http://") or u.startswith("https://"):
        return "dynamic"
    if any(k in d for k in ("live control", "dynamic runtime", "procmon", "runtime", "headless http", "reproduction")):
        return "dynamic"
    if any(k in d for k in ("strings", "static", "pe ", "import", "decompil")):
        return "static"
    return "static"


def build(conn: sqlite3.Connection) -> dict:
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    cats: dict[str, dict] = {}
    rows = cur.execute("""SELECT f.finding_id, f.category, f.status, e.url_or_ip, e.description
                          FROM findings f LEFT JOIN evidence e ON e.finding_id=f.finding_id""").fetchall()
    for r in rows:
        cat = r["category"] or "(uncategorised)"
        c = cats.setdefault(cat, {"findings": set(), "static": 0, "dynamic": 0})
        c["findings"].add(r["finding_id"])
        if r["url_or_ip"] is not None or r["description"] is not None:
            src = _evidence_source(r["url_or_ip"], r["description"])
            c[src] += 1
    return cats


def main():
    target = load_target()
    conn = get_connection(target)

    # ---- Part 1 audit table
    s = sum(1 for c in CAPABILITIES if c[1] == "static")
    d = sum(1 for c in CAPABILITIES if c[1] == "dynamic")
    md = ["# ModernPaint - Static vs Dynamic coverage\n",
          f"## Part 1 - Capability audit ({s} static, {d} dynamic)\n",
          "| Capability | Kind | Module | End-to-end | Writes to DB |",
          "|---|---|---|---|---|"]
    print("=" * 96)
    print(f"CAPABILITY AUDIT - {s} static, {d} dynamic")
    print("=" * 96)
    print(f"{'CAPABILITY':<44}{'KIND':<9}{'E2E':<5}WRITES")
    print("-" * 96)
    for name, kind, mod, e2e, wr in CAPABILITIES:
        print(f"{name:<44}{kind:<9}{'yes' if e2e else 'no':<5}{wr}")
        md.append(f"| {name} | {kind} | `{mod}` | {'yes' if e2e else 'no'} | {wr} |")

    # ---- Part 3 per-category coverage
    cats = build(conn)
    md += ["\n## Part 3 - Per-category coverage (evidence source)\n",
           "| Category | Findings | Static evidence | Dynamic evidence | Coverage |",
           "|---|---|---|---|---|"]
    print("\n" + "=" * 96)
    print("PER-CATEGORY COVERAGE (evidence source)")
    print("=" * 96)
    print(f"{'CATEGORY':<30}{'#F':<4}{'STATIC':<8}{'DYNAMIC':<9}COVERAGE")
    print("-" * 96)
    for cat in sorted(cats):
        c = cats[cat]
        nf = len(c["findings"])
        cov = ("both" if c["static"] and c["dynamic"] else
               "dynamic" if c["dynamic"] else "static" if c["static"] else "none")
        print(f"{cat:<30}{nf:<4}{c['static']:<8}{c['dynamic']:<9}{cov}")
        md.append(f"| {cat} | {nf} | {c['static']} | {c['dynamic']} | {cov} |")

    out_dir = Path(target.workspace_root) / "11_Final_Report"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "coverage_static_vs_dynamic.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (out_dir / "coverage_static_vs_dynamic.json").write_text(
        json.dumps({"capabilities": [dict(zip(
            ("name", "kind", "module", "end_to_end", "writes"), c)) for c in CAPABILITIES],
            "categories": {k: {"findings": sorted(v["findings"]), "static": v["static"],
                               "dynamic": v["dynamic"]} for k, v in cats.items()}}, indent=2),
        encoding="utf-8")
    print(f"\nWritten: {out_dir / 'coverage_static_vs_dynamic.md'}")
    conn.close()


if __name__ == "__main__":
    main()

"""Read-only console. Shows findings, coverage, and evidence for a run.
Performs NO mutation — promotion is only via validation_cli.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .db import Store


def show(run_dir: str) -> None:
    run = Path(run_dir)
    store = Store(run / "findings.db")
    findings = store.findings()
    print(f"=== RUN {run} (READ-ONLY) ===")
    print(f"findings: {len(findings)}")
    confirmed = [f for f in findings if f.get("validation", {}).get("by")]
    print(f"confirmed (human): {len(confirmed)}")
    print("-" * 70)
    for f in sorted(findings, key=lambda d: d.get("severity", "")):
        ev = len(f.get("evidence_ids", []))
        print(f"{f['id']}  [{f.get('confidence'):10}] {f.get('severity',''):13} "
              f"{f.get('component',''):14} ev={ev}  {f.get('title')}")
    cov_path = next(iter(sorted(run.glob("report*/Coverage_*.md"))), None) \
        or next(iter(sorted(run.glob("**/Coverage_*.md"))), None)
    if cov_path:
        print("-" * 70)
        print(f"coverage report: {cov_path}")
    store.close()


def main(argv=None):
    p = argparse.ArgumentParser(prog="aib-console", description="Read-only run viewer")
    p.add_argument("--run", required=True)
    args = p.parse_args(argv)
    show(args.run)


if __name__ == "__main__":
    main()

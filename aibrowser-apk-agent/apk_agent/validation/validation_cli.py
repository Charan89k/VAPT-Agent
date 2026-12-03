"""validation_cli — the ONLY interface that promotes a finding past Detected.

A human reviewer confirms a Detected finding by supplying their name, the
reproduction method, and real evidence (a file is ingested as evidence, or
existing evidence ids are referenced). Usage:

  # list findings in a run
  python -m aib_agent.validation.validation_cli list --run out\\aibrowser

  # confirm one (attaches a reproduction screenshot as evidence)
  python -m aib_agent.validation.validation_cli confirm --run out\\aibrowser \
      --finding VULN-abc123 --to Reproduced --actor "Pravallika Ch" \
      --method "Replayed GET with no auth; 200 + data" --evidence-file repro.png
"""
from __future__ import annotations

import argparse
from pathlib import Path

from ..db import Store
from ..evidence import EvidenceEngine
from ..models import Finding
from .state_machine import promote, TransitionError


def _load_findings(store: Store) -> dict[str, Finding]:
    out = {}
    for d in store.findings():
        try:
            out[d["id"]] = Finding(**d)
        except TypeError:
            # tolerate schema drift: keep known fields only
            known = {k: v for k, v in d.items() if k in Finding.__dataclass_fields__}
            out[d["id"]] = Finding(**known)
    return out


def cmd_list(args):
    store = Store(Path(args.run) / "findings.db")
    for f in _load_findings(store).values():
        human = "✔human" if f.validation.get("by") else ""
        print(f"{f.id}  [{f.confidence:16}] {human:7} {f.severity:13} {f.component:14} {f.title}")
    store.close()


def cmd_confirm(args):
    run = Path(args.run)
    store = Store(run / "findings.db")
    findings = _load_findings(store)
    f = findings.get(args.finding)
    if not f:
        raise SystemExit(f"finding {args.finding} not found in {run}")
    ev_ids = [e for e in (args.evidence.split(",") if args.evidence else []) if e]
    if args.evidence_file:
        ev_engine = EvidenceEngine(run, store=store)
        ev = ev_engine.capture_file(f.id, f"Human reproduction evidence ({args.actor})", args.evidence_file)
        ev_ids.append(ev.id)
        print(f"[evidence] ingested {args.evidence_file} -> {ev.id}")
    try:
        promote(f, to=args.to, actor=args.actor, method=args.method,
                evidence_ids=ev_ids, note=args.note or "")
    except TransitionError as e:
        raise SystemExit(f"REFUSED: {e}")
    store.save_finding(f)
    store.close()
    print(f"[ok] {f.id} -> {f.confidence} by {args.actor} (evidence: {ev_ids})")


def build_parser():
    p = argparse.ArgumentParser(prog="validation_cli",
                                description="Human validation gate (promote Detected findings)")
    sub = p.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("list"); pl.add_argument("--run", required=True); pl.set_defaults(func=cmd_list)
    pc = sub.add_parser("confirm")
    pc.add_argument("--run", required=True)
    pc.add_argument("--finding", required=True)
    pc.add_argument("--to", required=True, choices=["Validated", "Reproduced", "Not reproducible", "False positive"])
    pc.add_argument("--actor", required=True)
    pc.add_argument("--method", default="")
    pc.add_argument("--evidence", default="", help="comma-separated existing evidence ids")
    pc.add_argument("--evidence-file", default="", help="path to a reproduction artifact to ingest as evidence")
    pc.add_argument("--note", default="")
    pc.set_defaults(func=cmd_confirm)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

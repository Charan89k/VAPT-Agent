"""vapt-core command line.

  python -m vapt_core run --target targets/example_webapp.yaml
  python -m vapt_core findings RUN_DIR
  python -m vapt_core confirm RUN_DIR F-xxxx --by "Name" --note "How I reproduced it"
  python -m vapt_core reject  RUN_DIR F-xxxx --by "Name" --note "Why it is not real"
  python -m vapt_core report  RUN_DIR
"""
from __future__ import annotations

import argparse
import sys

from . import report, runner, validation
from .profile import ProfileError, load_profile
from .store import RunStore


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vapt_core")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--target", required=True)
    r.add_argument("--runs-root", default="runs")
    r.add_argument("--insecure-tls", action="store_true",
                   help="do not verify TLS (for test labs with self-signed certs)")
    f = sub.add_parser("findings"); f.add_argument("run_dir")
    for name in ("confirm", "reject"):
        p = sub.add_parser(name); p.add_argument("run_dir"); p.add_argument("finding_id")
        p.add_argument("--by", required=True); p.add_argument("--note", required=True)
        if name == "confirm":
            p.add_argument("--validated-only", action="store_true",
                           help="evidence confirms it but it was not re-run end to end")
            p.add_argument("--cvss-vector"); p.add_argument("--rationale")
    rp = sub.add_parser("report"); rp.add_argument("run_dir")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "run":
            store = runner.run(load_profile(a.target), a.runs_root, verify_tls=not a.insecure_tls)
            fs = store.findings()
            print(f"Run saved to {store.dir}")
            print(f"{len(fs)} detections (all need human review), "
                  f"{store.meta().get('requests_sent')} requests sent")
            for x in fs:
                print(f"  {x.id}  {x.severity:<8} {x.title}")
            print(f"Draft report: {report.render(store)}")
        elif a.cmd == "findings":
            for x in RunStore(a.run_dir).findings():
                print(f"{x.id}  {x.confidence:<15} {x.severity:<8} {x.title}")
        elif a.cmd == "confirm":
            x = validation.confirm(RunStore(a.run_dir), a.finding_id, by=a.by, note=a.note,
                                   reproduced=not a.validated_only,
                                   cvss_vector=a.cvss_vector, rationale=a.rationale)
            print(f"{x.id} -> {x.confidence} by {a.by} ({x.severity} {x.cvss_score})")
        elif a.cmd == "reject":
            x = validation.reject(RunStore(a.run_dir), a.finding_id, by=a.by, note=a.note)
            print(f"{x.id} -> {x.confidence}")
        elif a.cmd == "report":
            print(report.render(RunStore(a.run_dir)))
    except (ProfileError, validation.ValidationError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0

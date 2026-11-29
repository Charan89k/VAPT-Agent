"""Coverage checklist (FINISH_MODERNPAINT Part A item 6): the master-list proxy.

Lists the handbook's expected finding categories (the 9 phases + the stego vuln classes
from BUILD_TONIGHT.md Section 3) and marks which have a candidate finding vs none. A
category with ZERO candidates is where you are most likely losing points - fix those first.

    python -m scripts.coverage_check
Matches a category when a finding's CWE or its title/category text hits the keywords.
Counts any non-rejected finding as a candidate (Detected/Pending/Confirmed all count as coverage).
"""

from __future__ import annotations

import argparse

from config import load_target
from db import get_connection

# (label, [cwe tags], [keywords]) - a category is covered if any finding matches.
CATEGORIES = [
    ("Input validation (MP-DYN 1-8)", ["CWE-20"], ["input", "validation", "mp-dyn"]),
    ("DLL hijacking / binary planting", ["CWE-427"], ["dll", "hijack", "plant"]),
    ("Writable install/runtime dir", ["CWE-276"], ["writable", "permission", "winsec"]),
    ("Insecure local storage / secrets", ["CWE-312", "CWE-798", "CWE-311"], ["storage", "secret", "plaintext"]),
    ("Weak / hardcoded crypto", ["CWE-327", "CWE-321", "CWE-338"], ["crypto", "cipher", "weak"]),
    ("Recoverable hidden payload (stego)", ["CWE-311", "CWE-312"], ["payload", "lsb", "recover", "stego"]),
    ("Weak / crackable passphrase", ["CWE-521", "CWE-916"], ["passphrase", "password", "crack"]),
    ("Path traversal on extract", ["CWE-22"], ["traversal", "path", "extract"]),
    ("Memory safety on crafted carrier", ["CWE-787", "CWE-125", "CWE-676"], ["memory", "overflow", "crash"]),
    ("Metadata / temp leakage", ["CWE-212", "CWE-459"], ["metadata", "temp", "leak", "exif"]),
    ("Missing signing / tamper protection", ["CWE-347"], ["sign", "tamper", "unsigned"]),
    ("Network exposure", ["CWE-200"], ["network", "port", "listen"]),
    ("Vulnerable dependencies", ["CWE-1104"], ["dependency", "component", "cve"]),
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Show which expected finding categories have a candidate.")
    ap.add_argument("--target", default=None)
    args = ap.parse_args()
    target = load_target(args.target)
    db = get_connection(target)
    rows = [dict(zip(("fid", "cwe", "title", "cat", "status"), r)) for r in db.execute(
        "SELECT finding_id, cwe, title, category, status FROM findings")]
    db.close()
    live = [r for r in rows if (r["status"] or "").lower() not in ("false positive", "rejected", "not reproducible")]

    covered = 0
    print(f"=== Coverage checklist: {target.target_id} ({len(live)} live finding(s)) ===")
    for label, cwes, kws in CATEGORIES:
        hits = [r["fid"] for r in live if (r["cwe"] in cwes) or
                any(k in f"{r['title']} {r['cat']}".lower() for k in kws)]
        mark = "[x]" if hits else "[ ]"
        covered += 1 if hits else 0
        suffix = (" <- " + ", ".join(hits)) if hits else "   GAP (no candidate - likely losing points here)"
        print(f"  {mark} {label:<38}{suffix}")
    print(f"=== {covered}/{len(CATEGORIES)} categories have a candidate. Fill the GAPs before 6 Dec. ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

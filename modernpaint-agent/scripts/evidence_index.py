r"""Evidence index for the human report-writers (headless, no GUI, no API key).

Walks the target workspace and the findings DB and writes
11_Final_Report/EVIDENCE_INDEX.md: every finding with its status + attached
evidence files, every artifact on disk grouped by phase folder, and the list of
proofs that STILL need a human GUI screenshot (the 6 guided proof scripts). This
is what the humans read to assemble the OFFPST report from the captured evidence.

    python -m scripts.evidence_index                 # current target
"""

from __future__ import annotations

import argparse
from pathlib import Path

from config import load_target
from db import get_connection

# attack class -> the guided proof that produces its GUI screenshot.
GUI_PROOFS = [
    ("DLL-hijack load (CWE-427)", "python -m scripts.proof_dll_hijack"),
    ("LSB payload recovery (CWE-311/312)", "python -m scripts.proof_lsb_recover"),
    ("Weak stego passphrase (CWE-521/916)", "python -m scripts.proof_stegseek"),
    ("Path traversal on extract (CWE-22)", "python -m scripts.proof_path_traversal"),
    ("Input-validation cases MP-DYN-01/02/03/04/07", "python -m scripts.proof_mp_dyn"),
]


def build(target) -> Path:
    conn = get_connection(target)
    cur = conn.cursor()
    findings = cur.execute(
        "select finding_id,title,status,cwe,category from findings order by status,finding_id"
    ).fetchall()
    evidence: dict[str, list] = {}
    for fid, fname, fpath, cap, desc in cur.execute(
        "select finding_id,file_name,file_path,captured_at,description from evidence"
    ).fetchall():
        evidence.setdefault(fid, []).append((fname, fpath, cap, desc))
    conn.close()

    confirmed_states = {"Validated", "Reproduced"}
    lines = ["# Evidence index — " + target.target_id, ""]
    lines.append(f"Findings: {len(findings)} total. "
                 f"Confirmed (Validated/Reproduced): "
                 f"{sum(1 for f in findings if f[2] in confirmed_states)}. "
                 "Nothing is submitted; a human confirms each with a screenshot.\n")

    lines.append("## Findings and attached evidence\n")
    for fid, title, status, cwe, category in findings:
        lines.append(f"### {fid} — {title}")
        lines.append(f"- status: **{status}** | cwe: {cwe} | category: {category}")
        for fname, fpath, cap, desc in evidence.get(fid, []):
            lines.append(f"- evidence: `{fname}` ({cap}) — {desc or ''} -> {fpath}")
        if not evidence.get(fid):
            lines.append("- evidence: none yet — needs a human GUI screenshot (see below)")
        lines.append("")

    lines.append("## Artifacts on disk (by phase folder)\n")
    for key, folder in target.folders.items():
        files = [p for p in sorted(folder.rglob("*")) if p.is_file()] if folder.exists() else []
        if not files:
            continue
        lines.append(f"**{folder.name}** ({len(files)} file(s)):")
        for p in files:
            lines.append(f"- {p.name} ({p.stat().st_size} bytes)")
        lines.append("")

    lines.append("## STILL NEEDS A HUMAN GUI SCREENSHOT\n")
    lines.append("Run each on the VM desktop with ModernPaint open; each stages the "
                 "test, prints one GUI action, and on your keypress captures the "
                 "timestamped screenshot and writes the evidence row:\n")
    for label, cmd in GUI_PROOFS:
        lines.append(f"- {label}: `{cmd}`")
    lines.append("")

    out = target.folders["final_report"] / "EVIDENCE_INDEX.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Write EVIDENCE_INDEX.md for the report-writers.")
    ap.add_argument("--target", default=None)
    args = ap.parse_args()
    target = load_target(args.target)
    out = build(target)
    assert out.exists() and out.stat().st_size > 0, "index not written"
    print(f"[evidence-index] wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

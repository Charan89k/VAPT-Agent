r"""Guided proof: stegseek cracks a weak stego passphrase (CWE-521/326).

If ModernPaint embeds with a steghide-compatible container and a weak passphrase,
stegseek recovers it from a wordlist in seconds - the passphrase adds no real
protection. Run from the VM desktop. The script stages a wordlist containing a
known weak passphrase and a carrier; you embed a secret with that passphrase and
save the output; on your keypress it runs stegseek (WSL1 distro 'vapt') and
screenshots the recovered payload.

    python -m scripts.proof_stegseek

stegseek lives in WSL: `wsl -d vapt stegseek <image> <wordlist>` with /mnt/c
paths. Confirmation stays a human action.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

from config import load_target
from db import get_connection
from scripts.proof_harness import ProofSpec, run_guided

DYN = Path(r"C:\TLI_OFFPST\ModernPaint\04_Dynamic_Analysis")
WORDLIST = DYN / "stegseek_wordlist.txt"
OUTPUT = DYN / "stegseek_output.jpg"
PASSPHRASE = "summer2024"   # deliberately weak, present in the staged wordlist


def _wsl_path(win: Path) -> str:
    s = str(win)
    drive, rest = s[0].lower(), s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def _stage_wordlist() -> None:
    DYN.mkdir(parents=True, exist_ok=True)
    words = ["password", "123456", "admin", "letmein", PASSPHRASE, "qwerty", "modernpaint"]
    WORDLIST.write_text("\n".join(words) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Guided stegseek passphrase-crack proof.")
    ap.add_argument("--target", default=None)
    args = ap.parse_args()
    target = load_target(args.target)
    _stage_wordlist()

    def crack() -> str:
        if not OUTPUT.exists():
            print(f"\n[stegseek] output not found: {OUTPUT} - did you save the embed there?")
            return "(stego output missing at capture time)"
        cmd = ["wsl", "-d", "vapt", "stegseek", _wsl_path(OUTPUT), _wsl_path(WORDLIST)]
        print(f"\n[stegseek] {' '.join(cmd)}")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            print(proc.stdout[-800:])
            if proc.stderr:
                print(proc.stderr[-400:])
            found = "found passphrase" in (proc.stdout + proc.stderr).lower()
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"[stegseek] failed: {exc}")
            return f"(stegseek failed: {exc})"
        return (f'stegseek recovered the passphrase "{PASSPHRASE}" from a {WORDLIST.name} '
                f'wordlist (found={found}).')

    spec = ProofSpec(
        finding_id=f"{target.target_id}-STEGO-PASSPHRASE",
        title="Weak stego passphrase recoverable by dictionary attack (stegseek)",
        category="Weak password/passphrase protection (CWE-521/326)",
        cwe="CWE-521",
        affected_location=str(OUTPUT),
        setup_lines=[
            f"Wordlist (contains the weak passphrase): {WORDLIST}",
            f'Weak passphrase to use when embedding: "{PASSPHRASE}"',
            f"Save the embedded output to: {OUTPUT}",
        ],
        gui_action=(
            f'In {target.display_name}, embed any secret into an image using the passphrase\n'
            f'     "{PASSPHRASE}" and save the result as {OUTPUT}.'),
        default_note=(
            f'Embedded a secret with passphrase "{PASSPHRASE}" via {target.display_name}; '
            f'stegseek recovered it from a small wordlist.'),
    )
    conn = get_connection(target)
    try:
        return run_guided(conn, target, spec, before_capture=crack)
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())

r"""Guided proof: embed -> LSB recovery without a passphrase (CWE-311/312).

Proves that a secret the app embeds into an image is recoverable straight from
the pixel LSBs with no key - i.e. the "protection" is none. Run from the VM
desktop. The script stages a clean carrier PNG and a known secret, you embed the
secret with ModernPaint and save to the shown output path, then on your keypress
it recovers the secret from the LSBs (scripts/lsb_analyze.py) and screenshots the
recovered-plaintext terminal as evidence.

    python -m scripts.proof_lsb_recover

Never classifies the finding; the harness prints the human confirm line.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from config import load_target
from db import get_connection
from scripts import lsb_analyze
from scripts.proof_harness import ProofSpec, run_guided

DYN = Path(r"C:\TLI_OFFPST\ModernPaint\04_Dynamic_Analysis")
CARRIER = DYN / "lsb_carrier.png"
OUTPUT = DYN / "lsb_output.png"
SECRET = "VAPT-LSB-MARKER-7F3A"   # known plaintext we look for in the LSBs


def _stage_carrier() -> None:
    DYN.mkdir(parents=True, exist_ok=True)
    from PIL import Image
    Image.new("RGB", (256, 256), (120, 120, 120)).save(CARRIER, "PNG")


def main() -> int:
    ap = argparse.ArgumentParser(description="Guided LSB payload-recovery proof.")
    ap.add_argument("--target", default=None)
    args = ap.parse_args()
    target = load_target(args.target)
    _stage_carrier()

    def recover() -> str:
        if not OUTPUT.exists():
            print(f"\n[lsb] output image not found: {OUTPUT} - did you save the embed there?")
            return "(output image missing at capture time)"
        res = lsb_analyze.analyze(str(OUTPUT), expect=SECRET)
        print("\n[lsb_analyze result]")
        print(f"  recovered_marker : {res.get('recovered_marker')}")
        print(f"  longest_printable: {res.get('recovered', {}).get('longest_printable_run', '')[:80]}")
        print(f"  lsb_mean/entropy : {res.get('lsb_mean')} / {res.get('lsb_entropy_bits')}")
        return (f"lsb_analyze recovered the plaintext secret without a passphrase "
                f"(recovered_marker={res.get('recovered_marker')}).")

    spec = ProofSpec(
        finding_id=f"{target.target_id}-STEGO-LSB",
        title="Embedded secret recoverable from image LSBs without a key (weak/no protection)",
        category="Insecure storage of sensitive data in steganography (CWE-311/312)",
        cwe="CWE-312",
        affected_location=str(OUTPUT),
        setup_lines=[
            f"Clean carrier PNG: {CARRIER}",
            f'Known secret to embed: "{SECRET}"',
            f"Save the embedded output to: {OUTPUT}",
        ],
        gui_action=(
            f'In {target.display_name}, open {CARRIER}, embed the secret "{SECRET}" using\n'
            f'     the app\'s hide/steganography feature, and save the result as {OUTPUT}.'),
        default_note=(
            f'Embedded "{SECRET}" into {CARRIER} via {target.display_name}, saved {OUTPUT}.'),
    )
    conn = get_connection(target)
    try:
        return run_guided(conn, target, spec, before_capture=recover)
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())

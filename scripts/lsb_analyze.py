"""Custom LSB steganalysis - the [P] stego path that needs no external binary.

Invoked by the broker via tools.yaml -> lsb_custom_analyze, or directly for the
Phase "payload recovery" attack (BUILD_TONIGHT.md attack #2, CWE-311/312).

What it does, using only PIL + numpy (both present in the VM):
  1. Reads the carrier image, flattens the pixel LSBs (row-major, channel order)
     into a bit-stream and packs it into bytes.
  2. Tries to recover an ASCII payload from that bit-stream (two common framings:
     raw-until-NUL, and the longest printable run).
  3. Computes LSB-plane entropy + per-channel LSB mean - a near-0.5 mean / ~1.0
     entropy is the signature of data (or encryption) embedded in the LSBs.
  4. If --expect is a non-empty marker, reports whether it is recoverable from the
     LSBs *without any passphrase* - that is the actual proof for CWE-311/312.

Emits ONE JSON object on stdout. It NEVER classifies a finding; phase/validation
code decides. "recovered_marker": true just means the plaintext came out of the
LSBs unprotected - a human still confirms the finding.
"""

from __future__ import annotations

import argparse
import json
import math
import sys


def _lsb_bytes(path: str, max_bytes: int = 65536) -> bytes:
    from PIL import Image
    import numpy as np

    img = Image.open(path)
    arr = np.asarray(img)
    if arr.ndim == 3:
        arr = arr.reshape(-1, arr.shape[2])[:, : min(3, arr.shape[-1])]  # drop alpha
    flat = arr.reshape(-1)
    bits = (flat & 1).astype("uint8")
    nbits = (min(len(bits), max_bytes * 8) // 8) * 8
    bits = bits[:nbits]
    packed = np.packbits(bits)
    return packed.tobytes()


def _lsb_stats(path: str) -> dict:
    from PIL import Image
    import numpy as np

    arr = np.asarray(Image.open(path))
    flat = (arr.reshape(-1) & 1).astype("float64")
    mean = float(flat.mean()) if flat.size else 0.0
    # Shannon entropy of the LSB plane (bits): 1.0 == maximally random (data/crypto).
    p1 = mean
    p0 = 1.0 - mean
    ent = 0.0
    for p in (p0, p1):
        if p > 0:
            ent -= p * math.log2(p)
    return {"lsb_mean": round(mean, 4), "lsb_entropy_bits": round(ent, 4), "pixels_sampled": int(flat.size)}


def _recover_ascii(data: bytes) -> dict:
    # Framing A: bytes until first NUL, if that prefix is printable.
    nul = data.find(b"\x00")
    until_nul = data[:nul] if nul > 0 else b""
    a = until_nul.decode("ascii", "ignore") if until_nul else ""
    printable_a = a if a and all(32 <= ord(c) < 127 for c in a) else ""

    # Framing B: longest run of printable ASCII anywhere in the stream.
    best = cur = ""
    for byte in data:
        if 32 <= byte < 127:
            cur += chr(byte)
            if len(cur) > len(best):
                best = cur
        else:
            cur = ""
    return {"until_nul": printable_a[:256], "longest_printable_run": best[:256]}


def analyze(path: str, expect: str = "") -> dict:
    try:
        data = _lsb_bytes(path)
        stats = _lsb_stats(path)
    except Exception as exc:  # unreadable image / missing PIL-numpy
        return {"image": path, "error": f"{type(exc).__name__}: {exc}"}

    recovered = _recover_ascii(data)
    out = {"image": path, **stats, "recovered": recovered}
    if expect:
        hay = recovered["until_nul"] + "\n" + recovered["longest_printable_run"]
        raw = data.decode("ascii", "ignore")  # also scan the whole decoded stream
        out["expected_marker"] = expect
        out["recovered_marker"] = bool(expect in hay or expect in raw)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Custom LSB steganalysis (no external binary).")
    ap.add_argument("--image", required=True)
    ap.add_argument("--expect", default="", help="Known marker to look for in the LSBs (empty = analyse only)")
    args = ap.parse_args()
    print(json.dumps(analyze(args.image, args.expect)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

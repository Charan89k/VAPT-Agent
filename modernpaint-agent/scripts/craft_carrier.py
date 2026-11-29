"""Generate a benign crafted/malformed carrier image for input-handling tests.

Invoked by the broker via tools.yaml -> craft_carrier. Writes ONLY into the path
it is given (always inside the authorised evidence workspace). Nothing here is a
real exploit payload - these are malformed *inputs* to see whether the app
validates them (BUILD_TONIGHT.md attacks #4 path-traversal and #6 memory-safety).

--kind:
  oversize          a large valid PNG (dimension bomb) - tests bounds handling
  truncated_header  a PNG with its IDAT/trailer cut - tests malformed-file handling
  bad_magic         right extension, wrong magic bytes - tests format validation
  traversal_name    a small valid PNG whose *filename* encodes ..\\..\\ ; the
                    embedded-output-name traversal cannot be crafted blind without
                    the app's stego format, so this is flagged manual_required and
                    documents the intended test rather than faking a payload.

Emits ONE JSON object describing what was written.
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def _write_png_solid(path: str, w: int, h: int) -> None:
    from PIL import Image
    Image.new("RGB", (w, h), (127, 127, 127)).save(path, "PNG")


def craft(kind: str, out_path: str) -> dict:
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    info = {"kind": kind, "out_path": out_path}

    if kind == "oversize":
        _write_png_solid(out_path, 8000, 8000)
        info.update(note="8000x8000 valid PNG (dimension/bounds test)")
    elif kind == "truncated_header":
        _write_png_solid(out_path, 64, 64)
        data = open(out_path, "rb").read()
        open(out_path, "wb").write(data[: max(16, len(data) // 2)])  # cut it in half
        info.update(note="valid PNG header, body truncated at 50%")
    elif kind == "bad_magic":
        open(out_path, "wb").write(b"\xff\xd8NOT_A_REAL_IMAGE" + b"\x00" * 64)
        info.update(note=".png extension, non-PNG magic bytes (format-validation test)")
    elif kind == "traversal_name":
        _write_png_solid(out_path, 64, 64)
        info.update(
            note="valid carrier; the ..\\..\\ output-name traversal (CWE-22) needs the "
                 "app's stego container format to embed - cannot be crafted blind",
            manual_required=True,
            intended_output_name="..\\..\\..\\Users\\Public\\vapt_traversal_marker.txt",
        )
    else:
        return {"error": f"unknown kind '{kind}'", "valid_kinds": ["oversize", "truncated_header", "bad_magic", "traversal_name"]}

    info["bytes_written"] = os.path.getsize(out_path) if os.path.exists(out_path) else 0
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate a benign crafted carrier image.")
    ap.add_argument("--kind", required=True)
    ap.add_argument("--out", required=True, dest="out_path")
    args = ap.parse_args()
    print(json.dumps(craft(args.kind, args.out_path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

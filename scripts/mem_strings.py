"""Read a live process's committed memory and grep for secret-like strings.

Invoked by the broker via tools.yaml -> memory_dump_strings (approval-gated). Uses
ctypes (OpenProcess + VirtualQueryEx + ReadProcessMemory) - no external binary. It
is READ-ONLY: it never writes to the target process. Windows-only.

Walks committed, readable, non-image regions, extracts printable ASCII runs of at
least --min-len, and flags any containing secret-ish keywords (passphrase, key,
secret, token, password). Emits ONE JSON object. It reports candidates only; a
human confirms whether a hit is a real exposed secret (CLAUDE.md: no auto-confirm).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import re
import sys
from ctypes import wintypes

KEYWORDS = ("passphrase", "password", "secret", "token", "private key", "api_key", "apikey")
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
READABLE = (0x02, 0x04, 0x20, 0x40)  # READONLY, READWRITE, EXECUTE_READ, EXECUTE_READWRITE
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MAX_REGION = 32 * 1024 * 1024  # cap per-region read


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD), ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD), ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD),
    ]


def dump(pid: int, min_len: int) -> dict:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        return {"pid": pid, "error": f"OpenProcess failed (err {ctypes.get_last_error()}); run elevated / same user"}

    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % max(4, min_len))
    addr = 0
    hits, scanned_regions = [], 0
    mbi = MEMORY_BASIC_INFORMATION()
    try:
        while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            base = mbi.BaseAddress or 0
            size = min(mbi.RegionSize, MAX_REGION)
            if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE and not (mbi.Protect & PAGE_GUARD):
                buf = (ctypes.c_char * size)()
                read = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(read)):
                    scanned_regions += 1
                    for m in pattern.finditer(bytes(buf[: read.value])):
                        s = m.group().decode("ascii", "ignore")
                        low = s.lower()
                        if any(kw in low for kw in KEYWORDS):
                            hits.append(s[:200])
            addr = base + mbi.RegionSize
            if addr <= base:
                break
    finally:
        k32.CloseHandle(h)

    uniq = sorted(set(hits))
    return {"pid": pid, "min_len": min_len, "regions_scanned": scanned_regions,
            "secret_like_hits": uniq[:100], "hit_count": len(uniq)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Grep a live process's memory for secret-like strings (read-only).")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--min-len", type=int, default=6)
    args = ap.parse_args()
    if not sys.platform.startswith("win"):
        print(json.dumps({"pid": args.pid, "error": "Windows-only (ReadProcessMemory)"}))
        return 0
    print(json.dumps(dump(args.pid, args.min_len)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

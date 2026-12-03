"""Small cross-cutting utilities (Windows long-path safety)."""
from __future__ import annotations

import os
from pathlib import Path


def wp(path: str | os.PathLike) -> str:
    r"""Return a filesystem path safe for Windows' MAX_PATH (260) limit.

    On Windows, prefixes fully-qualified paths with the extended-length marker
    (\\?\) so deeply-nested outputs still open. No-op elsewhere.
    """
    s = os.path.abspath(str(path))
    if os.name == "nt" and not s.startswith("\\\\?\\"):
        if s.startswith("\\\\"):
            s = "\\\\?\\UNC\\" + s[2:]
        else:
            s = "\\\\?\\" + s
    return s


def write_text(path: str | os.PathLike, content: str, encoding: str = "utf-8") -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(wp(p), "w", encoding=encoding, newline="") as fh:
        fh.write(content)
    return str(p)


def write_bytes(path: str | os.PathLike, data: bytes) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(wp(p), "wb") as fh:
        fh.write(data)
    return str(p)


def read_bytes(path: str | os.PathLike) -> bytes:
    p = Path(path)
    if not p.exists():
        return b""
    with open(wp(p), "rb") as fh:
        return fh.read()

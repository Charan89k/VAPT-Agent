"""Evidence & validation engine.

Principle (methodology §15): NO EVIDENCE = NO COMPLETION. Every finding carries
a structured evidence package (manifest.json) with SHA-256 hashes and exact
timestamps. Screenshots are stamped with date/time + URL/IP per the CERT-In rule.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .models import Evidence, Finding, now_iso
from .util import read_bytes, wp, write_bytes, write_text


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class EvidenceEngine:
    def __init__(self, run_dir: str | Path, store=None, stamp: bool = True,
                 timezone: str = "Asia/Kolkata"):
        self.run_dir = Path(run_dir)
        self.ev_dir = self.run_dir / "evidence"
        self.ev_dir.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.stamp = stamp
        self.timezone = timezone

    # --- capture ----------------------------------------------------------
    def capture_text(self, finding_id: str, description: str, content: str,
                     source_tool: str = "") -> Evidence:
        name = f"{finding_id}_{_short()}.txt"
        path = self.ev_dir / name
        data = content.encode("utf-8", "replace")
        write_bytes(path, data)
        ev = Evidence(kind="text", description=description, path=str(path),
                      sha256=_sha256_bytes(data), source_tool=source_tool,
                      finding_id=finding_id)
        return self._persist(ev)

    def capture_file(self, finding_id: str, description: str, src_path: str | Path,
                     source_tool: str = "") -> Evidence:
        src = Path(src_path)
        data = read_bytes(src)
        ev = Evidence(kind="file", description=description, path=str(src),
                      sha256=_sha256_bytes(data), source_tool=source_tool,
                      finding_id=finding_id)
        return self._persist(ev)

    def screenshot(self, finding_id: str, description: str, url_or_ip: str = "",
                   region=None) -> Evidence:
        """Capture + stamp a screenshot. Falls back to a text evidence note when
        screen-capture libs are unavailable (headless/CI)."""
        ts = now_iso()
        name = f"{finding_id}_{_short()}.png"
        path = self.ev_dir / name
        ok = self._grab_and_stamp(path, ts, url_or_ip, region)
        if ok:
            data = read_bytes(path)
            ev = Evidence(kind="screenshot", description=description, path=str(path),
                          sha256=_sha256_bytes(data), url_or_ip=url_or_ip,
                          captured_at=ts, finding_id=finding_id)
        else:
            note = (f"[screenshot placeholder] {description}\n"
                    f"timestamp: {ts}\nurl/ip: {url_or_ip or 'N/A'}\n"
                    f"(install Pillow+mss to enable live stamped capture)")
            ev = self.capture_text(finding_id, f"screenshot note: {description}", note)
            ev.url_or_ip = url_or_ip
        return self._persist(ev)

    def _grab_and_stamp(self, path: Path, ts: str, url_or_ip: str, region) -> bool:
        try:
            import mss
            from PIL import Image, ImageDraw
            with mss.mss() as sct:
                mon = region or sct.monitors[0]
                raw = sct.grab(mon)
                img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
            draw = ImageDraw.Draw(img)
            banner = f"{ts}   |   {url_or_ip or 'local'}"
            draw.rectangle([(0, 0), (max(380, 8 * len(banner)), 22)], fill=(0, 0, 0))
            draw.text((6, 5), banner, fill=(255, 255, 0))
            img.save(wp(path), format="PNG")
            return True
        except Exception:
            return False

    # --- confidence promotion --------------------------------------------
    @staticmethod
    def attach(finding: Finding, *evidence: Evidence) -> None:
        for ev in evidence:
            if ev and ev.id not in finding.evidence_ids:
                finding.evidence_ids.append(ev.id)

    def package(self, finding: Finding) -> str:
        """Write a per-finding evidence manifest and return its path."""
        manifest = {
            "finding_id": finding.id,
            "title": finding.title,
            "confidence": finding.confidence,
            "created_at": now_iso(),
            "evidence": [],
        }
        if self.store is not None:
            manifest["evidence"] = self.store.evidence_for(finding.id)
        out = self.ev_dir / f"{finding.id}_manifest.json"
        write_text(out, json.dumps(manifest, indent=2))
        return str(out)

    def _persist(self, ev: Evidence) -> Evidence:
        if self.store is not None:
            self.store.save_evidence(ev)
        return ev


_counter = {"n": 0}


def _short() -> str:
    _counter["n"] += 1
    return f"{_counter['n']:04d}"

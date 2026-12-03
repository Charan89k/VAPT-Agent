"""Scope & authorization policy. The broker calls this before every action."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Decision:
    allowed: bool
    reason: str = ""
    requires_approval: bool = False
    gate: str = "auto"      # auto | review | manual


@dataclass
class ScopePolicy:
    name: str = "unnamed"
    targets: list[dict[str, Any]] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    approvals: dict[str, Any] = field(default_factory=dict)
    forbidden: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "ScopePolicy":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(
            name=(data.get("assessment", {}) or {}).get("name", "unnamed"),
            targets=data.get("targets", []) or [],
            hosts=data.get("hosts", []) or [],
            approvals=data.get("approvals", {}) or {},
            forbidden=data.get("forbidden", []) or [],
        )

    # --- target authorization --------------------------------------------
    def authorize_target(self, path: str | Path) -> Decision:
        p = Path(path).resolve()
        for t in self.targets:
            tp = Path(t.get("path", "")).resolve()
            exact = (tp == p)
            basename = (tp.name == p.name)
            if not exact and not basename:
                continue
            want_hash = t.get("sha256")
            # A basename-only match (different path, same filename) must be backed
            # by a SHA-256 — otherwise a swapped binary of the same name would pass.
            if not exact and not want_hash:
                continue
            if want_hash:
                if not p.exists():
                    return Decision(False, f"target missing: {p}")
                if sha256_file(p).lower() != str(want_hash).lower():
                    continue  # try another scope entry; may still match exactly elsewhere
            return Decision(True, "target in scope" if exact else "target in scope (basename+hash)")
        return Decision(False, f"target not in authorized scope: {p}")

    def authorize_host(self, host: str) -> Decision:
        if host in self.hosts:
            return Decision(True, "host in scope")
        return Decision(False, f"host not in authorized scope: {host}")

    # --- approval gate for a tool run ------------------------------------
    def gate_for(self, risk: str, privileges: str, tool_approval: str) -> Decision:
        risk = (risk or "low").lower()
        order = {"low": 0, "medium": 1, "high": 2}
        auto_max = str(self.approvals.get("auto_max_risk", "low")).lower()
        gate = tool_approval or "auto"
        if privileges == "admin":
            gate = "manual"
        if order.get(risk, 0) > order.get(auto_max, 0) and gate == "auto":
            gate = "review" if risk == "medium" else "manual"
        return Decision(
            allowed=True,
            requires_approval=(gate != "auto"),
            gate=gate,
            reason=f"risk={risk} priv={privileges} -> gate={gate}",
        )

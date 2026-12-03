"""Planner — chooses the ordered analysis phases.

DeterministicPlanner mirrors the doc's tool-selection engine: .NET targets lead
with managed-code analysis; native targets lead with binary analysis. Claude,
when enabled, may re-prioritise based on evidence collected so far, but is
constrained to analyzer names (it never executes anything itself).
"""
from __future__ import annotations

import json
import os
from typing import Any

_ANALYZER_NAMES = ["static", "ghidra", "filesystem", "dependency", "network", "dynamic", "thickclient"]


class DeterministicPlanner:
    def plan(self, target) -> list[str]:
        t = (target.type or "unknown").lower()
        if t == "dotnet":
            # managed code: ILSpy-style static; Ghidra (native) not applicable
            order = ["static", "dependency", "filesystem", "network", "dynamic", "thickclient"]
        elif t == "native":
            # native: Ghidra headless runs right after lightweight static recon
            order = ["static", "ghidra", "filesystem", "dependency", "network", "dynamic", "thickclient"]
        else:
            order = list(_ANALYZER_NAMES)
        return order

    def explain(self) -> str:
        return "deterministic (target-type driven)"


class ClaudePlanner:
    """Optional. Asks Claude to order analyzers given the recon summary."""

    def __init__(self, model: str):
        self.model = model
        self._det = DeterministicPlanner()

    def plan(self, target) -> list[str]:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
            recon = {k: v for k, v in (target.recon or {}).items()
                     if k in ("arch", "runtime", "is_dotnet", "authenticode_signed",
                              "protections", "packing_suspect", "imported_dlls")}
            prompt = (
                "You are the planning layer of a VAPT agent. Given target recon, return a "
                "JSON array ordering these analyzer phases by priority. Only use these names: "
                f"{_ANALYZER_NAMES}. You do NOT execute anything; a sandboxed broker does.\n\n"
                f"Target type: {target.type}\nRecon: {json.dumps(recon)[:1500]}\n\n"
                'Respond with ONLY a JSON array, e.g. ["static","filesystem",...].'
            )
            msg = client.messages.create(
                model=self.model, max_tokens=300,
                messages=[{"role": "user", "content": prompt}],
            )
            text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
            arr = json.loads(text[text.index("["): text.rindex("]") + 1])
            order = [a for a in arr if a in _ANALYZER_NAMES]
            # append any missing phases so coverage is never dropped
            for a in _ANALYZER_NAMES:
                if a not in order:
                    order.append(a)
            return order or self._det.plan(target)
        except Exception:
            return self._det.plan(target)

    def explain(self) -> str:
        return f"claude ({self.model}) with deterministic fallback"


def build_planner(mode: str, model: str, claude_ok: bool):
    if mode == "deterministic" or (mode == "auto" and not claude_ok):
        return DeterministicPlanner()
    if mode in ("claude", "auto") and claude_ok:
        return ClaudePlanner(model)
    return DeterministicPlanner()

"""Planner — ordered analysis phases for the APK. Deterministic by default;
Claude may reprioritise (constrained to analyzer names) when an API key is set."""
from __future__ import annotations

import json
import os

_PHASES = ["manifest", "code", "dependency", "dynamic"]


class DeterministicPlanner:
    def plan(self, profile) -> list[str]:
        return list(_PHASES)

    def explain(self) -> str:
        return "deterministic (MASVS static-first)"


class ClaudePlanner:
    def __init__(self, model: str):
        self.model = model
        self._det = DeterministicPlanner()

    def plan(self, profile) -> list[str]:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
            prompt = ("Order these Android APK analyzer phases by priority. Only use these names: "
                      f"{_PHASES}. You do NOT execute anything. Respond with ONLY a JSON array.")
            msg = client.messages.create(model=self.model, max_tokens=120,
                                         messages=[{"role": "user", "content": prompt}])
            text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
            arr = json.loads(text[text.index("["):text.rindex("]") + 1])
            order = [a for a in arr if a in _PHASES]
            for a in _PHASES:
                if a not in order:
                    order.append(a)
            return order or self._det.plan(profile)
        except Exception:
            return self._det.plan(profile)

    def explain(self) -> str:
        return f"claude ({self.model}) with deterministic fallback"


def build_planner(mode: str, model: str, claude_ok: bool):
    if mode == "deterministic" or (mode == "auto" and not claude_ok):
        return DeterministicPlanner()
    if mode in ("claude", "auto") and claude_ok:
        return ClaudePlanner(model)
    return DeterministicPlanner()

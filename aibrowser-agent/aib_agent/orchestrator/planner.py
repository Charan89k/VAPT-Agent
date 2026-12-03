"""Planner — ordered analysis phases for the AI Browser surface.

Deterministic by default; Claude may reprioritise given recon, constrained to
analyzer names (it never executes anything). Runs with no API key.
"""
from __future__ import annotations

import json
import os

_PHASES = ["desktop_static", "ghidra", "container_scan", "docker_exposure", "server_http", "pairing_flow"]


class DeterministicPlanner:
    def plan(self, profile) -> list[str]:
        # If the server is reachable, lead with server-side; else lead with static.
        base = (profile.get("server", {}) or {}).get("base_url")
        if base:
            return ["server_http", "pairing_flow", "docker_exposure",
                    "container_scan", "desktop_static", "ghidra"]
        return list(_PHASES)

    def explain(self) -> str:
        return "deterministic (surface-driven)"


class ClaudePlanner:
    def __init__(self, model: str):
        self.model = model
        self._det = DeterministicPlanner()

    def plan(self, profile) -> list[str]:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
            summary = {
                "server_reachable": bool((profile.get("server", {}) or {}).get("base_url")),
                "desktop_present": bool((profile.get("components", {}).get("desktop_exe", {}) or {}).get("path")),
                "server_present": bool((profile.get("components", {}).get("search_server", {}) or {}).get("path")),
            }
            prompt = ("You are the planner of an AI-Browser VAPT agent. Order these analyzer phases by priority. "
                      f"Only use these names: {_PHASES}. You do NOT execute anything.\n"
                      f"Context: {json.dumps(summary)}\nRespond with ONLY a JSON array.")
            msg = client.messages.create(model=self.model, max_tokens=200,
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

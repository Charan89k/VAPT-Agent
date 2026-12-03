r"""Tool Scout: Claude recommends ADDITIONAL tools to close coverage gaps.

Given the target's attack surface, the evidence collected so far, and the EXACT
set of tools already in the registry, Claude proposes further reputable tools/
techniques that would find vulnerabilities the current arsenal might miss.

SAFETY (this is a RECOMMENDER, not an installer/executor):
  * It writes PROPOSALS only - a ready-to-review tools.yaml entry + an official
    install command per tool. It NEVER downloads, installs, or runs anything.
  * A human reviews, installs the ones they trust, and (with approval) the entry
    is appended to tools.yaml; the wide-scan then runs it on the next cycle.
  * 'find ALL vulnerabilities' is not achievable; this maximises coverage, and
    accuracy is still enforced by research -> proof -> validation_cli confirm.

    python -m agents.tool_scout                 # propose, write recommended_tools.yaml
    python -m agents.tool_scout --dry-run        # print only
"""

from __future__ import annotations

import argparse
import json

import anthropic
import yaml

from agents.research_agent import gather
from broker.registry import ToolRegistry
from config import ORCHESTRATOR_MODEL, api_client, load_target

SYSTEM = """You are the tooling lead for an authorised CERT-In VAPT. You are given the \
app's attack surface, the evidence collected so far, and the EXACT list of tools \
already in the agent's registry. Recommend ADDITIONAL, well-established, reputable \
tools or techniques that would close COVERAGE GAPS for THIS target - tools NOT already \
in the registry - so that fewer real vulnerabilities are missed.

Rules:
- Tie every recommendation to THIS app's surface and the evidence (e.g. a local HTTP \
REST API -> an API fuzzer / auth tester; a native exe -> a specific binary-analysis or \
fuzzing tool). Do not recommend tools irrelevant to the observed surface.
- Only reputable, widely-used, benign tools from official sources. NEVER recommend \
malware, destructive exploits, credential-stuffing of third parties, or anything that \
acts on systems outside the authorised local target.
- For each tool give: name; category; the weakness class it targets; a rationale tied \
to the evidence; a safe install command (official source); and a proposed registry \
entry: command_template (with {param} placeholders only), params (the placeholder \
names), risk (low|medium|high), approval (true for anything intrusive/dynamic), and \
required_binary. Prefer non-destructive, benign-PoC usage.
- These are PROPOSALS for a human to review and install before anything runs. Do not \
assume they will auto-execute. Be precise; do not pad the list with marginal tools."""

SCHEMA = {
    "type": "object",
    "properties": {
        "recommendations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "category": {"type": "string"},
                    "targets_weakness": {"type": "string"},
                    "rationale": {"type": "string"},
                    "install": {"type": "string"},
                    "command_template": {"type": "string"},
                    "params": {"type": "array", "items": {"type": "string"}},
                    "risk": {"type": "string"},
                    "approval": {"type": "boolean"},
                    "required_binary": {"type": "string"},
                    "confidence": {"type": "string"},
                },
                "required": ["name", "category", "targets_weakness", "rationale", "install",
                             "command_template", "params", "risk", "approval",
                             "required_binary", "confidence"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["recommendations"],
    "additionalProperties": False,
}


def propose(target, client, model):
    blocks = gather(target)
    current = sorted(ToolRegistry().all_names())
    blocks.append({"type": "text", "text": "TOOLS ALREADY IN THE REGISTRY (do NOT re-propose these):\n"
                                            + json.dumps(current)})
    blocks.append({"type": "text", "text": "Recommend additional tools to close the remaining coverage gaps."})
    resp = client.beta.messages.create(
        model=model, max_tokens=16000, system=SYSTEM,
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": SCHEMA}},
        betas=["server-side-fallback-2026-07-01"], fallbacks="default",
        messages=[{"role": "user", "content": blocks}],
    )
    if resp.stop_reason == "refusal":
        raise ValueError("Claude declined the tool-scout step.")
    text = next(b.text for b in resp.content if b.type == "text")
    return json.loads(text)["recommendations"]


def main() -> int:
    ap = argparse.ArgumentParser(description="Recommend additional VAPT tools for the target (proposals only).")
    ap.add_argument("--target", default=None)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    target = load_target(args.target)
    try:
        client = api_client()
    except ValueError as exc:
        print(f"Error: {exc}"); return 1
    try:
        recs = propose(target, client, ORCHESTRATOR_MODEL)
    except (ValueError, anthropic.APIError) as exc:
        print(f"[tool-scout] FAILED - {exc}"); return 1

    for r in recs:
        print(f"[tool-scout] {r['name']:16} ({r['risk']}) -> {r['targets_weakness']}")
    if not args.dry_run:
        out = target.folders["findings"] / "recommended_tools.yaml"
        out.write_text(
            "# Tool Scout recommendations (PROPOSALS ONLY - review + install before use).\n"
            "# Approved entries can be appended to tools.yaml; the wide-scan then runs them.\n\n"
            + yaml.safe_dump({"recommended_tools": recs}, sort_keys=False, width=100),
            encoding="utf-8")
        print(f"\n[tool-scout] {len(recs)} proposals -> {out}")
        print("[tool-scout] SAFETY: nothing installed or run. Review, install the trusted ones, "
              "then append approved registry entries to tools.yaml.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

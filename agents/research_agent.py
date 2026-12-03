r"""Research Agent: Claude turns collected evidence into a ranked hypothesis list.

Given the app class (steganography), the static/ProcMon/AccessChk evidence already
collected, and the Section 2 tool arsenal (read from the live registry), Claude
proposes a prioritised list of vulnerability hypotheses for THIS target and, per
hypothesis, the exact next tool + params to run to prove or disprove it.

Each hypothesis is written as a `findings` row with status 'Detected' (db.record_detected).
It NEVER writes past Detected - validation (a separate agent) proposes, a human confirms.
The proposed tool+params are stored in poc_steps so the broker/human can run them.

    python -m agents.research_agent                 # ingest workspace evidence, propose
    python -m agents.research_agent --dry-run        # print hypotheses, write nothing
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

import anthropic

from broker.registry import ToolRegistry
from config import ORCHESTRATOR_MODEL, Target, api_client, load_target
from db import get_connection, record_detected

MAX_FILE_CHARS = 40_000   # per evidence file fed to Claude; truncation is marked

SYSTEM = """You are the research lead of an authorised CERT-In VAPT of a local \
Windows application. You are given: a description of what the app IS and its attack \
surface, the static-analysis and dynamic evidence collected so far, and the exact \
catalogue of tools the broker can run. Produce a PRIORITISED list of vulnerability \
hypotheses for THIS specific target.

Rules:
- Reason about the weakness classes that actually fit THIS app's described attack \
surface and evidence. Do NOT assume a fixed app type. Consider, where the \
description/evidence supports them:
  * Native/desktop: DLL search-order hijack / untrusted search path (especially an \
unsigned exe that loads DLLs from a user-writable directory), hardcoded \
secrets/credentials, weak or homegrown crypto, insecure local storage, memory safety \
on crafted file input, metadata/temp-file leakage.
  * Embedded or local web / HTTP / REST API surface: SQL injection, command injection, \
path traversal / directory traversal / null-byte tricks, broken authentication and \
weak session/token handling, broken access control / IDOR, business-logic abuse \
(wallets, credits, refunds, pricing, licensing), SSRF, XSS, insecure deserialization, \
weak password policy, sensitive information disclosure.
  * Licensing / activation: forgeable or weakly-validated keys, client-side trust.
- Ground every hypothesis in the given evidence (strings, endpoints, payload constants \
baked into the binary, writable dirs, network listeners) or in a weakness class the \
described surface clearly exposes. Do NOT invent evidence or vulnerabilities the app's \
surface does not support.
- For each hypothesis give the CWE, the affected location, a description, and \
poc_steps: the concrete steps to prove it. Then name proposed_tool (EXACTLY one tool \
name from the provided catalogue) and proposed_params (the params that tool needs) as \
the next action. If no catalogue tool fits (e.g. an HTTP API test), name the closest \
one and put the concrete manual request/steps in poc_steps.
- priority: 1 = highest. Rank the hypotheses the evidence most directly supports highest.
- These are hypotheses (status Detected), NOT confirmed findings. A human confirms \
later. Be precise, not alarmist."""

HYP_SCHEMA = {
    "type": "object",
    "properties": {
        "hypotheses": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "short UPPER-KEBAB id, e.g. DLL-HIJACK"},
                    "title": {"type": "string"},
                    "category": {"type": "string"},
                    "cwe": {"type": "string"},
                    "affected_location": {"type": "string"},
                    "description": {"type": "string"},
                    "poc_steps": {"type": "string"},
                    "proposed_tool": {"type": "string"},
                    "proposed_params": {"type": "string", "description": "params the proposed_tool needs, as a JSON object string, e.g. {\"exe_path\": \"...\"}"},
                    "priority": {"type": "integer"},
                },
                "required": ["slug", "title", "category", "cwe", "affected_location",
                             "description", "poc_steps", "proposed_tool", "proposed_params", "priority"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["hypotheses"],
    "additionalProperties": False,
}


def _read(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"[unreadable: {exc}]"
    if len(text) <= MAX_FILE_CHARS:
        return text
    return text[:MAX_FILE_CHARS] + f"\n[TRUNCATED: {MAX_FILE_CHARS} of {len(text)} chars]"


def gather(target: Target) -> list[dict]:
    """Static + dynamic evidence files in the workspace + the live tool catalogue.
    Raw ProcMon CSV is skipped (huge); its filtered events live in the summaries."""
    app_class = target.app_class or "local Windows application (app class not specified)"
    app_desc = target.app_description or ""
    blocks: list[dict] = [{"type": "text", "text":
        f"TARGET: {target.target_id}\nAPP CLASS: {app_class}\n"
        + (f"APP DESCRIPTION / ATTACK SURFACE:\n{app_desc}\n" if app_desc else "")
        + f"TECHNOLOGY (DIE recon): {target.technology}\nEXE: {target.exe_path}"}]

    root = target.workspace_root
    if root.is_dir():
        for path in sorted(root.rglob("*_summary.json")) + sorted(root.rglob("*.log")):
            if path.suffix == ".csv" or path.stat().st_size > 2_000_000:
                continue
            rel = path.relative_to(root)
            blocks.append({"type": "text", "text": f"EVIDENCE {rel}:\n{_read(path)}"})

    reg = ToolRegistry()
    catalogue = [{"name": t.name, "phase": t.phase, "params": t.params,
                  "description": t.description.strip()[:200]} for t in
                 (reg.get(n) for n in reg.all_names())]
    blocks.append({"type": "text", "text": "TOOL CATALOGUE (choose proposed_tool from these names only):\n"
                                           + json.dumps(catalogue, indent=1)})
    blocks.append({"type": "text", "text": "Produce the prioritised hypothesis list as instructed."})
    return blocks


def _finding_rows(target: Target, hyps: list[dict], valid_tools: set[str]) -> list[dict]:
    rows = []
    for h in sorted(hyps, key=lambda x: x.get("priority", 99)):
        tool = h["proposed_tool"]
        tool_note = tool if tool in valid_tools else f"{tool} [NOT IN REGISTRY - research agent picked an unknown tool]"
        poc = (f"{h['poc_steps'].strip()}\n\n"
               f"Proposed next test: {tool_note} with params {h['proposed_params']}")
        rows.append({
            "finding_id": f"{target.target_id}-{h['slug'].strip().strip('-')}",
            "title": h["title"].strip(),
            "category": h["category"].strip(),
            "cwe": h["cwe"].strip() or "N/A",
            "affected_location": h["affected_location"].strip(),
            "description": h["description"].strip(),
            "poc_steps": poc,
            "_priority": h.get("priority", 99),
        })
    return rows


def propose(db: sqlite3.Connection, target: Target, client, model: str, write: bool = True) -> list[dict]:
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        system=SYSTEM,
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": HYP_SCHEMA}},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        messages=[{"role": "user", "content": gather(target)}],
    )
    if response.stop_reason == "refusal":
        category = getattr(response.stop_details, "category", None)
        raise ValueError(f"Claude declined the research step (category={category}).")
    if response.stop_reason == "max_tokens":
        raise ValueError("Research answer was cut off (max_tokens).")
    text = next(b.text for b in response.content if b.type == "text")
    data = json.loads(text)
    valid_tools = set(ToolRegistry().all_names())
    rows = _finding_rows(target, data["hypotheses"], valid_tools)
    if write:
        for row in rows:
            record_detected(db, {k: v for k, v in row.items() if not k.startswith("_")})
        db.commit()
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="Claude proposes a ranked vulnerability-hypothesis list.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--dry-run", action="store_true", help="Print hypotheses, write no findings")
    args = ap.parse_args()

    target = load_target(args.target)
    db = get_connection(target)
    try:
        client = api_client()
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1
    try:
        rows = propose(db, target, client, ORCHESTRATOR_MODEL, write=not args.dry_run)
    except (ValueError, anthropic.APIError) as exc:
        print(f"[Research] FAILED - {exc}")
        return 1
    verb = "would record" if args.dry_run else "recorded (Detected)"
    for r in rows:
        print(f"[Research] P{r['_priority']} {verb}: {r['finding_id']} - {r['title']} ({r['cwe']})")
    db.close()
    print(f"[Research] {len(rows)} hypotheses. Next: run the proposed tools, then "
          f"python -m scoring.validation_agent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

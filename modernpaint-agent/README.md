# CERT-In OFFPST — AI VAPT Agent

A **Claude-orchestrated vulnerability-assessment agent** for the CERT-In OFFPST 2026
practical skill test. It discovers an application's attack surface across many
parameters, validates findings, scores them with **CVSS v4.0**, captures
reproducible evidence, and emits a report in the **CERT-In OFFPST format**.

Built to the design in `Security AI Agents` and the **Truth Labs CERT-In VAPT
7-stage methodology**. See [`PLAN_OF_ACTION.md`](PLAN_OF_ACTION.md) for the full design.

> **Scope & ethics.** Run only against assets you are authorized to test, in an
> **isolated VM**. The agent enforces an explicit scope allowlist and a tool
> approval broker; it performs no destructive actions, payments, or file
> modification. This repository builds the *agent*; it does not download or
> execute the OFFPST testbed binaries for you.

## Architecture

```
Claude Orchestrator → Policy/Tool Broker → {Recon, Static, Dynamic, Filesystem,
Network, Dependency, Thick-client} → Evidence/Validation Engine → CVSS v4.0 →
CERT-In Report (Part 1 + Part 2)
```

Claude *plans*; a deterministic, allowlisted **broker** *executes* (list-form argv,
no shell, timeouts, scope + approval gates). Discovery, validation, and scoring
are separate, so a scanner alert or a crash is never auto-promoted to a vuln.
**Without an API key the agent runs fully on a deterministic planner.**

## Install

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Core deps (`pefile`, `cvss`, `PyYAML`, `Jinja2`) are enough to run the pipeline.
`anthropic`, `Pillow`, `mss`, `streamlit` are optional enhancements.

## Quick start

```powershell
# 1) See which tools are installed on this host
python -m certin_vapt.cli list-tools --target-type native

# 2) Prove the pipeline end-to-end (benign placeholder binary)
python run_demo.py

# 3) Score a CVSS v4.0 vector
python -m certin_vapt.cli score --vector "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"

# 4) Recon any PE (pure-Python, no external tools)
python -m certin_vapt.cli recon --target C:\path\to\app.exe
```

## Assess a real testbed (in an isolated VM)

1. Copy `config/scope.example.yaml` → `config/scope.yaml`; set the target `path`
   and `sha256` (pin the exact binary), and any in-scope `hosts`.
2. Install the tool subset your target needs
   (native → Ghidra/WinDbg/Procmon; .NET → ILSpy/dnSpyEx; network → nmap).
3. Run:

```powershell
python -m certin_vapt.cli assess `
  --target C:\testbed\ModernPaint.exe `
  --scope config\scope.yaml `
  --testbed "Testbed 2 - ModernPaint" `
  --out out\modernpaint
```

Outputs under `out\modernpaint\`:
`findings.db` · `evidence\` (per-finding manifests + stamped screenshots) ·
`tool_output\` · `report\CERTIn_OFFPST_*.md` and `*.html` (print-to-PDF ready).

Enable Claude planning: `setx ANTHROPIC_API_KEY "sk-ant-…"` (new shell), set
`orchestrator.mode: auto` in `config/settings.yaml`.

Optional UI: `streamlit run app/streamlit_app.py`.

## What it checks ("various parameters")

| Category | Examples | Engine |
|---|---|---|
| Executable identification | arch, runtime (.NET/native), signature, ASLR/DEP/CFG, packing | pure-Python (`pefile`) |
| Static | missing signature, hard-coded secrets, cleartext HTTP, dangerous APIs | pure-Python + FLOSS/ILSpy/Ghidra |
| Filesystem | writable install dir, DLL search-order hijack | pure-Python + icacls/AccessChk |
| Dependency | outdated/known-vulnerable bundled components | watchlist + Syft/Grype |
| Network | service/TLS exposure of in-scope hosts | nmap |
| Dynamic | runtime behaviour (gated, manual approval) | Procmon/WinDbg |
| Thick-client | storage, entitlement, file handling, IPC, updates, memory | OWASP Thick-Client ASVS checklist |

Only **Validated/Reproduced** findings are counted as confirmed
(*NO EVIDENCE = NO COMPLETION*). CVSS severity and business risk are reported
separately; a local desktop app is scored `AV:L`, never auto-`AV:N`.

## Layout

```
certin_vapt/
  config.py models.py db.py util.py           # core
  scope.py tool_registry.py broker.py         # policy + execution
  cvss.py evidence.py                          # scoring + evidence
  recon/pe_recon.py                            # pure-Python recon
  analyzers/                                    # static, filesystem, dependency,
                                                #   network, dynamic, thick_client
  orchestrator/ planner.py agent.py            # Claude/deterministic + loop
  reporting/ certin_report.py                  # CERT-In format (MD + HTML)
config/  settings.yaml  tool_registry.yaml  scope.example.yaml
app/streamlit_app.py   run_demo.py   tests/
```

## Tests

```powershell
pip install pytest
pytest -q
```

## Limitations

Automated tools cannot find every vulnerability (business-logic and
context-dependent flaws especially). Treat agent output as a validated starting
point; apply technical QA and manual verification before submission, and attach
screenshots stamped with exact date/time + URL/IP as CERT-In requires.

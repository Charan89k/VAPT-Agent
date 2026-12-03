# AI Browser VAPT Agent — CERT-In OFFPST Testbed 1

A **dedicated** Claude-orchestrated VAPT agent for the OFFPST **AI Browser** testbed
(project `TLI-AIB-2026-001`). Separate from the ModernPaint (Testbed 2) agent.

**In scope:** AI Browser desktop client (`AI-Browser-Forge-Desktop-*.exe`) · the
Dockerised search server (`AI-Browser-Search-Server-*.exe`) + its server-side HTTP
API + QR pairing flow. **Out of scope:** the Android/APK.

> **Authorized, isolated-VM, deliberately-vulnerable testbed only.** Benign,
> non-destructive verification. Loopback/local server only. Nothing is submitted
> to CERT-In by this tool.

## Hard rules enforced in code (not just documented)

1. **No auto-promotion.** Automated analysis only ever emits `Detected`. A finding
   becomes `Validated`/`Reproduced` **only** through the human-gated
   `validation_cli` → `validation/state_machine.py::promote` (requires an actor,
   a reproduction method, and real evidence). A fresh unattended run is **0 Confirmed**.
2. **No self-directory findings.** The agent's own run/scratch/`_download` dirs are
   never reportable. Directory/DLL-hijack findings require the TARGET's **real
   install path** (`components.desktop_exe.install_path`); otherwise it's coverage.
3. **Coverage ≠ findings.** Gaps/blocked/manual areas go to the **coverage report**,
   never the findings table or count.
4. **No placeholder evidence** in the findings DB; demos live under `out/_pipeline_demo`.
5. **Confirmed = human-confirmed only.**
6. **Benign dynamic checks** that degrade to coverage when the server/Docker is absent.

## Architecture (ported from the proven ModernPaint agent)

```
Claude/deterministic planner → Policy+Tool Broker (allowlist, list-argv, no shell,
timeouts, approval gates) → analyzers → Evidence engine (SHA-256, manifests,
stamped screenshots) → CVSS v4.0 (AV:L default) → CERT-In DRAFT + Coverage report
                         ↑ human-only: validation_cli → state machine
```

Analyzers: `desktop_static` · `container_scan` (Trivy/Syft/Grype + compose review +
server-binary PE) · `docker_exposure` (unauth Docker API, benign loopback) ·
`server_http` (auth, authz, transport, headers, info-disclosure, reflected-input,
injection-signal, rate-limit — benign) · `pairing_flow` (QR/trust).

## Install

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
# capability on this host
python -m aib_agent.cli list-tools --target-type native

# pipeline demo (benign placeholder — NOT an assessment)
python run_pipeline_demo.py

# the real assessment (auto-detects extracted binaries; safe before extraction)
python run_assessment.py

# read-only review + human validation gate
python -m aib_agent.console --run out\aibrowser
python -m aib_agent.validation.validation_cli list --run out\aibrowser
python -m aib_agent.validation.validation_cli confirm --run out\aibrowser `
   --finding VULN-xxxx --to Reproduced --actor "<name>" `
   --method "<how reproduced>" --evidence-file <repro.png>
```

## Runbook — completing Steps 2/3 against the real testbed (human)

The package `dANTE.zip` is **WinZip-AES encrypted**; autonomous extraction is not
permitted (resembles credential cracking and was correctly blocked). A human must:

1. Extract the two in-scope exes from `dANTE.zip` (7-Zip/Windows, with the archive
   password) into `C:\TLI_OFFPST\AIBrowser\_download\dANTE_extracted\dANTE\`.
2. (Optional, real install-path checks) Install the desktop client on a reference
   host and set `components.desktop_exe.install_path` in `config/target_aibrowser.yaml`.
3. Start Docker Desktop, launch the Search Server, note its loopback URL and set
   `server.base_url` (+ `endpoints`) and `container.image` in the profile.
4. `python run_assessment.py` → Step 2 (static, real PE recon) + Step 3 (dynamic,
   benign server-side checks) produce a DRAFT CERT-In report + coverage report.
5. A human reviewer confirms each real finding via `validation_cli` (with evidence),
   completes GUI/desktop-dynamic steps flagged in the coverage report, then the
   report is finalised for submission.

## Layout

```
aib_agent/
  config.py models.py db.py util.py coverage.py            # core + coverage
  scope.py tool_registry.py broker.py cvss.py evidence.py   # policy/exec/scoring/evidence
  recon/pe_recon.py                                         # pure-Python PE/.NET recon
  analyzers/ desktop_static container_scan docker_exposure server_http pairing_flow
  validation/ state_machine.py validation_cli.py           # human-only promotion gate
  orchestrator/ planner.py agent.py                        # Detected-only loop
  reporting/ certin_report.py coverage_report.py           # CERT-In DRAFT + coverage
  console.py cli.py
config/ settings.yaml tool_registry.yaml target_aibrowser.yaml scope.example.yaml
run_assessment.py  run_pipeline_demo.py  tests/  BUILD_LOG.md
```

## Tests

```powershell
pip install pytest; pytest -q
```
Covers: no auto-promotion, promotion requires human + evidence, self-dir guard,
end-to-end 0-Confirmed, Detected-only discovery.

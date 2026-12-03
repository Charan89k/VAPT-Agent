# AI Browser VAPT Agent (CERT-In OFFPST — Testbed 1)

A Claude-orchestrated **Vulnerability Assessment & Penetration Testing agent** for the OFFPST
**AI Browser** testbed. It discovers the attack surface, runs tooling through a safe broker,
validates findings, scores them with **CVSS v4.0**, captures reproducible evidence, and produces a
report in the **CERT-In OFFPST format** — while keeping every automated finding at *Detected* until
a human confirms it.

> **Project:** `TLI-AIB-2026-001`  ·  **In scope:** AI Browser desktop client + Dockerised search
> server + its HTTP API + QR pairing.  **Out of scope:** the Android/APK.

---

## Table of contents
1. [How it works](#how-it-works)
2. [What it checks](#what-it-checks)
3. [Prerequisites](#prerequisites)
4. [Install](#install)
5. [Get & extract the testbed](#get--extract-the-testbed)
6. [Run an assessment](#run-an-assessment)
7. [Review & confirm findings](#review--confirm-findings)
8. [Command reference](#command-reference)
9. [Output layout](#output-layout)
10. [Running in different environments](#running-in-different-environments)
11. [Troubleshooting](#troubleshooting)
12. [Safety & rules of engagement](#safety--rules-of-engagement)
13. [Tests](#tests)

---

## How it works

```
 Planner (Claude or deterministic)         <- decides WHAT to look at next
        |  (runs with no API key)
        v
 Policy & Tool Broker                       <- the ONLY thing that runs tools:
   allowlist . list-arg commands . no shell .  timeouts . approval gates . scope
        |
        v
 Analyzers -> desktop_static . container_scan . docker_exposure . server_http . pairing_flow
        |
        v
 Evidence engine (SHA-256, manifests, timestamped screenshots)
        |
        v
 CVSS v4.0 scoring  ->  CERT-In OFFPST report (DRAFT)  +  Coverage report
```

**Three rules the agent enforces in code (not just docs):**
1. **Automated analysis only ever produces `Detected`.** A finding becomes `Validated` / `Reproduced`
   (i.e. *Confirmed*) **only** when a human promotes it via `validation_cli` with real evidence. A
   fresh unattended run is always **0 Confirmed** — that is correct, not a bug.
2. **The agent never reports its own working directories as findings.** "Writable directory" /
   DLL-hijack findings only apply to the target's real install path.
3. **Coverage != findings.** Areas that were skipped, blocked, or need a human step are listed in a
   separate **coverage report**, never padded into the findings count.

---

## What it checks

| Component | Checks |
|---|---|
| **Desktop client** (`.exe`) | Authenticode signature, binary mitigations (ASLR/DEP/CFG), embedded secrets, cleartext endpoints, dangerous imports, DLL-search-order hijack (vs the real install path) |
| **Search server** (`.exe` / container) | Binary signature & secrets, container image CVEs (Trivy/Syft+Grype), `docker-compose` misconfig, **unauthenticated Docker API** exposure |
| **Server HTTP API** (dynamic) | Authentication & authorization, transport (TLS), security headers, information disclosure, reflected-input (XSS) and injection *signals* — all with **benign, non-destructive** probes |
| **QR pairing / trust** | Whether pairing material is served without a challenge; token strength (manual) |

---

## Prerequisites

- **Windows 10/11** (the testbed binaries are Windows x64). An **isolated VM** is required for any
  step that *launches* the testbed (dynamic testing). Static analysis is safe on a normal workstation.
- **Python 3.12+** and **pip**.
- **Git** (to clone this repo) and **7-Zip** (to extract the testbed archive).
- **Docker Desktop** — only for dynamic server-side testing.
- **Optional tools** (the agent uses them when present and skips them cleanly otherwise):
  Trivy, Syft, Grype (container scanning), Nmap (network), Sysinternals (AccessChk/TCPView),
  FLOSS/ILSpy (deeper static). Install only what your target needs.

---

## Install

```powershell
git clone https://github.com/Charan89k/VAPT-Agent.git
cd VAPT-Agent\aibrowser-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Core dependencies (`pefile`, `cvss`, `PyYAML`) are enough to run the full pipeline. `anthropic`,
`Pillow`, `mss` are optional (Claude planning + live stamped screenshots).

**(Optional) enable Claude planning:**
```powershell
setx ANTHROPIC_API_KEY "sk-ant-..."
```
Open a new shell afterwards. Without a key the agent uses a deterministic planner — everything still works.

---

## Get & extract the testbed

1. Download the OFFPST package (`dANTE.zip`) from the CERT-In SFTP server into an **isolated VM**,
   inside a dedicated, git-ignored folder — e.g. `C:\TLI_OFFPST\AIBrowser\_download\`.
2. The archive is **AES-encrypted**; extract the two in-scope executables with the **archive password
   provided by CERT-In** (this is *not* your SFTP login password):

```powershell
& "C:\Program Files\7-Zip\7z.exe" x "C:\TLI_OFFPST\AIBrowser\_download\dANTE.zip" -o"C:\TLI_OFFPST\AIBrowser\_download\dANTE_extracted" "dANTE\AI-Browser-Forge-Desktop-3.0.2-windows-x64.exe" "dANTE\AI-Browser-Search-Server-2.5.2-windows-x64.exe"
```

You should end up with the two `.exe` files under `_download\dANTE_extracted\dANTE\`.
**Treat these binaries as untrusted, deliberately-vulnerable material — only ever run them in the VM.**

---

## Run an assessment

The simplest entry point auto-detects the extracted binaries and runs the full pipeline:

```powershell
python run_assessment.py
```

What happens:
- **Static** (safe anywhere): parses both binaries — signature, mitigations, imports, secrets.
- **Container / Docker posture**: image CVE scan (if Trivy + an image ref are available), compose
  review, and a benign loopback probe for an exposed Docker API.
- **Dynamic server-side**: runs **only if** you point it at a running server (see below); otherwise
  each area is recorded as *coverage: blocked* — never a fabricated finding.

### Enable dynamic server-side testing (isolated VM)
1. Start **Docker Desktop**, then launch the Search Server exe.
2. Find the loopback port it opened and the image it built:
   ```powershell
   Get-NetTCPConnection -State Listen | Where-Object LocalAddress -in '127.0.0.1','0.0.0.0','::1' | Select LocalPort
   docker ps --format "{{.Image}}  {{.Ports}}"
   ```
3. Edit `config\target_aibrowser.yaml` -> set `server.base_url` (e.g. `http://127.0.0.1:<port>`),
   `server.endpoints.search` / `.pair`, and `container.image`.
4. Re-run `python run_assessment.py`. The server-side and pairing checks now execute.

---

## Review & confirm findings

Everything the agent finds is **Detected** (a lead), never auto-confirmed.

```powershell
# read-only summary of a run
python -m aib_agent.console --run out\aibrowser

# list findings and their confidence
python -m aib_agent.validation.validation_cli list --run out\aibrowser

# a human promotes a verified finding, attaching real reproduction evidence
python -m aib_agent.validation.validation_cli confirm --run out\aibrowser `
  --finding VULN-xxxxxxxx --to Reproduced --actor "Your Name" `
  --method "How you reproduced it" --evidence-file C:\path\to\repro_screenshot.png
```

`confirm` **requires** an actor, a reproduction method, and at least one evidence file — this is the
gate that turns a lead into a reportable, *Confirmed* finding.

---

## Command reference

| Command | Purpose |
|---|---|
| `python run_assessment.py` | Auto-detect binaries + run the whole pipeline -> DRAFT report + coverage |
| `python -m aib_agent.cli list-tools --target-type native` | Show which analysis tools are installed here |
| `python -m aib_agent.cli recon --target <exe>` | Pure-Python recon of one binary (no external tools) |
| `python -m aib_agent.cli assess --profile <yaml> --scope <yaml> --out <dir>` | Run against a specific profile/scope into a named folder |
| `python -m aib_agent.cli score --vector "CVSS:4.0/..."` | Score a CVSS v4.0 vector |
| `python -m aib_agent.console --run <dir>` | Read-only view of a run |
| `python -m aib_agent.validation.validation_cli list\|confirm ...` | Human validation gate |

---

## Output layout

```
out\aibrowser\
  findings.db                      # SQLite store of findings, evidence, tool runs
  evidence\                        # per-finding evidence + manifests (SHA-256, timestamps)
  tool_output\                     # captured stdout/stderr/artifacts from tools
  report\
    CERTIn_OFFPST_..._DRAFT.md     # CERT-In report (Markdown)
    CERTIn_OFFPST_..._DRAFT.html   # same report, print-to-PDF ready
    Coverage_...md                 # what was covered / blocked / needs a human step
```

The `out\` folder is git-ignored and never committed.

---

## Running in different environments

Findings are environment-dependent (install path, privileges, OS, installed tools). Run each
environment into its own folder and compare:

```powershell
python -m aib_agent.cli assess --profile config\target_aibrowser.yaml --scope config\scope.yaml --out out\win11_admin
python -m aib_agent.cli assess --profile config\target_aibrowser.yaml --scope config\scope.yaml --out out\win11_user
```

For DLL-hijack / install-dir ACL checks, install the client on a reference host and set
`components.desktop_exe.install_path` in the profile. Repeat on Win10 vs Win11 VMs as needed.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Run takes a couple of minutes on the desktop exe | The desktop client is ~700 MB. The string/secret sweep is capped at 160 MB (the rest is noted as *partial* coverage; run FLOSS on the full file for exhaustive coverage). |
| A tool shows `skipped` / `blocked` in coverage | That tool isn't installed, or the server/Docker isn't running. Install it or start the service and re-run. Nothing is fabricated in its absence. |
| Server-side checks all "blocked" | `server.base_url` isn't set or the server isn't reachable. Launch the server in the VM and set the URL in the profile. |
| `0 Confirmed` after a run | Expected. Promote verified findings with `validation_cli`. |
| A finding looks wrong (e.g. a CA/CRL URL) | That's why findings stay *Detected*. Triage before confirming; false positives are meant to be dropped here. |

---

## Safety & rules of engagement

- Run only against assets you are authorized to test, inside an **isolated VM**.
- The agent is **non-destructive**: no data modification, no payments, no DoS, benign probes only.
- Scope is enforced from `config\scope.yaml` (path + optional SHA-256 pin, authorized hosts).
- **Confirmation is human-only** — the agent cannot mark its own findings Confirmed.
- Nothing is submitted to CERT-In by this tool. The Android/APK is out of scope.

---

## Tests

```powershell
pip install pytest
pytest -q
```
Covers: no auto-promotion, promotion requires a human + evidence, the self-directory guard, and an
end-to-end run that yields 0 Confirmed.

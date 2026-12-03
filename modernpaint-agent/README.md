# ModernPaint VAPT Agent (CERT-In OFFPST — Testbed 2)

A Claude-orchestrated **thick-client VAPT agent** for the OFFPST **ModernPaint** Windows application.
It performs executable reconnaissance, drives security tools through a safe broker (including an
optional **Ghidra** headless pass), scores findings with **CVSS v4.0**, captures evidence, and
produces a report in the **CERT-In OFFPST format**.

> **In scope:** `ModernPaint.exe` (Windows x64 thick client) and its runtime behaviour.
> ModernPaint is a **Kafka client** — dynamic testing needs a Kafka broker running (see below).

---

## Table of contents
1. [How it works](#how-it-works)
2. [What it checks](#what-it-checks)
3. [Prerequisites](#prerequisites)
4. [Install](#install)
5. [Get & extract the testbed](#get--extract-the-testbed)
6. [Run an assessment](#run-an-assessment)
7. [Multi-environment runs (`run_envs.sh`)](#multi-environment-runs-run_envssh)
8. [Ghidra integration](#ghidra-integration)
9. [Dynamic testing & the Kafka dependency](#dynamic-testing--the-kafka-dependency)
10. [Command reference](#command-reference)
11. [Output layout](#output-layout)
12. [Troubleshooting](#troubleshooting)
13. [Safety & rules of engagement](#safety--rules-of-engagement)
14. [Tests](#tests)

---

## How it works

```
 Planner (Claude or deterministic)
        v
 Policy & Tool Broker   (allowlist . list-arg commands . no shell . timeouts . approval gates . scope)
        v
 Analyzers -> static . ghidra . filesystem . dependency . network . dynamic . thick_client
        v
 Evidence engine (SHA-256, manifests, timestamped screenshots)
        v
 CVSS v4.0 scoring  ->  CERT-In OFFPST report
```

The shared core (broker, evidence engine, CVSS v4.0, CERT-In report) is the same proven base used by
the AI Browser agent. For native binaries the planner runs lightweight Python recon first, then the
**Ghidra** headless pass, then the remaining analyzers.

---

## What it checks

| Area | Checks |
|---|---|
| Executable identification | Architecture, runtime (.NET vs native), Authenticode signature, packing (section entropy) |
| Static | Missing signature, disabled mitigations (ASLR/DEP/CFG), embedded secrets, cleartext endpoints, dangerous imports |
| **Ghidra (native)** | Confirms dangerous APIs are actually **referenced** (cross-refs > 0) via a headless analysis + post-script — stronger than an import-table mention |
| Filesystem | Writable install directory, DLL-search-order hijack |
| Dependency | Outdated / known-vulnerable bundled components (SBOM via Syft+Grype when present) |
| Thick-client | Local storage, entitlement/authorization, insecure file handling, IPC, update channel (OWASP Thick-Client ASVS checklist) |

---

## Prerequisites

- **Windows 10/11**; an **isolated VM** for any step that launches the app (dynamic testing).
- **Python 3.12+**, **pip**, **Git**, **7-Zip**.
- **Optional:** **Ghidra** (for the native deep-analysis pass), **Docker Desktop** + a **Kafka broker**
  (for dynamic testing), FLOSS/ILSpy, Sysinternals. The agent uses tools when present and skips them
  cleanly otherwise.

---

## Install

```powershell
git clone https://github.com/Charan89k/VAPT-Agent.git
cd VAPT-Agent\modernpaint-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Core deps (`pefile`, `cvss`, `PyYAML`, `Jinja2`) are enough. `anthropic`, `Pillow`, `mss` are optional.

---

## Get & extract the testbed

Download the OFFPST package from the CERT-In SFTP into an isolated VM, then extract `ModernPaint.exe`
with the **archive password provided by CERT-In**:

```powershell
& "C:\Program Files\7-Zip\7z.exe" x "C:\path\to\vpro_confidential.zip" -o"C:\TLI_OFFPST\ModernPaint\_download"
```

Set the extracted path in `config\scope.yaml` (copy from `config\scope.example.yaml`):

```yaml
targets:
  - path: "C:/TLI_OFFPST/ModernPaint/_download/vpro_confidential/ModernPaint.exe"
    sha256: null
    type: "auto"
```

**Treat the binary as untrusted, deliberately-vulnerable material — only ever run it in the VM.**

---

## Run an assessment

```powershell
python -m certin_vapt.cli assess `
  --target "C:\TLI_OFFPST\ModernPaint\_download\vpro_confidential\ModernPaint.exe" `
  --scope config\scope.yaml `
  --testbed "Testbed 2 - ModernPaint" `
  --out out\baseline
```

Static analysis only **parses** the binary (safe on any box). The report and evidence land under
`out\baseline\`.

---

## Multi-environment runs (`run_envs.sh`)

Findings are environment-dependent (install location, privilege level, OS, installed tools). The
bundled runner executes the static assessment across several install-location environments, each into
its own folder, and prints a finding-count comparison:

```powershell
bash run_envs.sh
```

It covers: `env1_static` (default location), `env2_peruser` (per-user install — writable-dir/DLL-hijack
surface), `env3_programfiles` (admin install; needs an **elevated** terminal), and `env4_fulltooling`
(whatever analysis tools are installed here). **Re-run the script inside each VM / under each account**
to cover the Win10-vs-Win11 and admin-vs-non-admin dimensions — that is where extra findings appear.

---

## Ghidra integration

For native targets the agent runs **`analyzeHeadless`** with the `ghidra_scripts\ExtractFindings.py`
post-script, **waits** for it (up to the configured timeout), and turns Ghidra-confirmed dangerous-API
cross-references into a finding (with the Ghidra output saved as evidence). It degrades cleanly —
`skipped` (not installed) or `timeout` records a note, never a fabricated finding.

**Enable it** (Ghidra is not required, but recommended for native depth) by making `analyzeHeadless`
reachable, one of:

```powershell
# option A: add Ghidra's support dir to PATH for this shell
$env:PATH += ";C:\ghidra\support"
```
```yaml
# option B: set an absolute path in config\tool_registry.yaml under tools.ghidra
  ghidra:
    path: "C:/ghidra/support/analyzeHeadless.bat"
```

Tune analysis time with `tools.ghidra.max_runtime_s` (default 1800 s) and the `-analysisTimeoutPerFile`
value in its template. A 50 MB+ native binary legitimately takes 10–60 minutes in Ghidra — if CPU is
busy it is progressing, not hung.

---

## Dynamic testing & the Kafka dependency

`ModernPaint.exe` is a **Kafka producer/consumer** and **blocks at startup waiting for a broker on
`localhost:9092`**. If dynamic testing "hangs near Kafka," that's the cause. Start a local single-node
broker in the VM first:

```powershell
docker run -d --name kafka -p 9092:9092 apache/kafka:3.9.0
```
```powershell
# verify it's listening, then launch the app
Get-NetTCPConnection -LocalPort 9092 -State Listen
```

With the broker up, the app proceeds and you can observe its traffic. The Kafka link is itself
assessment-relevant: it uses **PLAINTEXT** (no TLS/SASL) — a cleartext/unauthenticated message bus
(CWE-319 / CWE-306) worth capturing as a dynamic finding.

> **Note on FLOSS:** on native binaries the agent runs FLOSS for string corroboration. FLOSS is slow
> on large files; it is capped at 180 s so runs don't appear to hang. The pure-Python recon already
> extracts strings/secrets, so FLOSS is only corroboration.

---

## Command reference

| Command | Purpose |
|---|---|
| `python -m certin_vapt.cli assess --target <exe> --scope <yaml> --testbed "..." --out <dir>` | Full assessment into a named folder |
| `python -m certin_vapt.cli recon --target <exe>` | Pure-Python recon of the binary |
| `python -m certin_vapt.cli list-tools --target-type native` | Show installed analysis tools |
| `python -m certin_vapt.cli score --vector "CVSS:4.0/..."` | Score a CVSS v4.0 vector |
| `bash run_envs.sh` | Run the static assessment across environments and compare counts |
| `python run_demo.py` | Pipeline demo against a benign placeholder binary |

---

## Output layout

```
out\<run-name>\
  findings.db
  evidence\            # per-finding evidence + manifests (incl. Ghidra output)
  tool_output\         # captured tool stdout/stderr/artifacts
  ghidra_proj\         # temporary Ghidra project (auto-created per native run)
  report\
    CERTIn_OFFPST_Testbed_2_-_ModernPaint.md
    CERTIn_OFFPST_Testbed_2_-_ModernPaint.html
```

The `out\` folder is git-ignored and never committed.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Dynamic run "stuck near kafka" | The app needs a Kafka broker on `localhost:9092`. Start one (see above). |
| Run seems to hang on a native binary | That's the FLOSS corroboration step (now capped at 180 s). Wait for it or install a faster toolset. |
| Ghidra never runs | `analyzeHeadless` isn't reachable. Add Ghidra's `support` dir to PATH or set `tools.ghidra.path`. |
| Ghidra "runs forever" | Large native binary = long auto-analysis (10–60 min). Lower `-analysisTimeoutPerFile` / `max_runtime_s`. |
| A tool shows as not installed | Install it or ignore — the agent records the gap and continues. |

---

## Safety & rules of engagement

- Run only against assets you are authorized to test, inside an **isolated VM**.
- The agent is **non-destructive**; testing stays on the local/loopback app and broker.
- Scope is enforced from `config\scope.yaml`. Nothing is submitted to CERT-In by this tool.

---

## Tests

```powershell
pip install pytest
pytest -q
```
Covers the CVSS engine, scope/broker safety, and an end-to-end pipeline run (including the Ghidra
analyzer wiring, which skips cleanly when Ghidra is absent).

# AI Browser APK VAPT Agent (CERT-In OFFPST — Testbed 1, Android)

A Claude-orchestrated **Android APK** VAPT agent for the AI Browser mobile app. It performs
OWASP **MASVS/MASTG**-aligned static analysis (manifest, signing, components, secrets, native libs)
and plans the dynamic (emulator) tests, scores findings with **CVSS v4.0**, captures evidence, and
produces a **CERT-In OFFPST** report — with every automated finding staying *Detected* until a human
confirms it.

> **Project:** `TLI-AIB-2026-001-APK`  ·  **Target:** `AI-Browser-Forge-3.0.0.apk`
> Shares its core (broker, evidence, CVSS, report, coverage, human-confirm gate) with the desktop/server agent.

---

## How it works

```
 Planner (Claude or deterministic)
        v
 Policy & Tool Broker   (allowlist, list-arg commands, no shell, timeouts, approval gates, scope)
        v
 Analyzers -> manifest . code . dependency . dynamic
        v
 Evidence engine (SHA-256, manifests, timestamped screenshots)
        v
 CVSS v4.0 scoring  ->  CERT-In OFFPST report (DRAFT)  +  Coverage report
```

Same guarantees as the other agents: **automated analysis is Detected-only** (promotion is human-gated
via `validation_cli`), **coverage is tracked separately** from findings, and nothing is fabricated when
a tool/emulator is missing. A fresh run is **0 Confirmed** by design.

## What it checks (OWASP MASVS/MASTG)

| Analyzer | Checks |
|---|---|
| **manifest** | debuggable, allowBackup, cleartext traffic / network-security-config, signing scheme (v1-only → Janus), exported components without a permission, requested permissions |
| **code** | embedded secrets (API keys, tokens, private keys), cleartext/JDBC endpoints (PKI URLs filtered out); deeper decompile via jadx when installed |
| **dependency** | bundled native libraries & ABIs, known-risky components; SBOM→CVE via Syft/Grype when installed |
| **dynamic** *(emulator, gated)* | install/launch, local-storage & logcat leakage, TLS/pinning interception, exported-component exploitation, WebView runtime, Frida hooks, QR-pairing — planned as coverage until an emulator is wired |

## Prerequisites

- **Python 3.12+**, **pip**, **7-Zip** (to extract the APK from the OFFPST archive).
- **Android 10+ emulator** + **platform-tools (adb)** — only for dynamic testing, in an isolated VM.
- **Optional:** jadx, apktool (deep decompile), Syft/Grype (dependency CVEs), frida-tools. The agent
  uses them when present and records coverage when absent. Static Phase 1 needs only `androguard`.

## Install

```powershell
git clone https://github.com/Charan89k/VAPT-Agent.git
cd VAPT-Agent\aibrowser-apk-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Get & extract the APK

Download the OFFPST package into an isolated VM and extract the APK with the **archive password
provided by CERT-In**:

```powershell
& "C:\Program Files\7-Zip\7z.exe" x "C:\TLI_OFFPST\AIBrowser\_download\dANTE.zip" -o"C:\TLI_OFFPST\AIBrowser\_download\dANTE_extracted" "dANTE\AI-Browser-Forge-3.0.0.apk"
```

## Run (static — Phase 1)

```powershell
python run_assessment.py
```
Auto-detects the extracted APK and writes the DRAFT report + coverage report under `out\apk\`.
Or target explicitly:
```powershell
python -m apk_agent.cli assess --profile config\target_apk.yaml --scope config\scope.yaml --out out\apk
```

## Run (dynamic — emulator, isolated VM)

1. Start an **Android 10+ emulator**; confirm `adb devices` shows it.
2. Copy `config\target_apk.example.yaml` → `config\target_apk.yaml` and set `dynamic.adb_serial`
   (e.g. `emulator-5554`).
3. Re-run the assessment. With `adb_serial` set, the agent **drives the benign checks automatically**
   via the broker: `adb install` + launch, **logcat leakage** scan, **local-storage inspection**
   (`run-as` pull of shared_prefs/files), **exported-component** launch, and a read-only **Frida
   resilience probe** (`frida_scripts/pinning_probe.js` — it only logs, never bypasses). Findings stay
   *Detected*. Traffic interception (mitmproxy/Burp) and the QR-pairing flow remain human-driven and are
   recorded as *manual-required*. Any missing tool (adb/frida) degrades to coverage — nothing is faked.
   Requires an opt-in: dynamic tools are gated, and setting `adb_serial` is what authorizes them.

## Review & confirm findings

```powershell
python -m apk_agent.console --run out\apk
python -m apk_agent.validation.validation_cli list --run out\apk
python -m apk_agent.validation.validation_cli confirm --run out\apk `
  --finding VULN-xxxxxxxx --to Reproduced --actor "Your Name" `
  --method "How you reproduced it" --evidence-file C:\path\to\repro.png
```

## Command reference

| Command | Purpose |
|---|---|
| `python run_assessment.py` | Auto-detect APK + full pipeline → DRAFT + coverage |
| `python -m apk_agent.cli recon --target app.apk` | Pure-Python APK recon (androguard) |
| `python -m apk_agent.cli assess --profile <yaml> --scope <yaml> --out <dir>` | Run against a profile/scope |
| `python -m apk_agent.cli list-tools` | Show installed Android tools |
| `python -m apk_agent.cli score --vector "CVSS:4.0/..."` | Score a CVSS v4.0 vector |
| `python -m apk_agent.console --run <dir>` | Read-only run view |

## Output layout

```
out\apk\
  findings.db
  evidence\            # per-finding evidence + manifests
  tool_output\         # captured tool output (jadx/syft/adb/…)
  report\
    CERTIn_OFFPST_..._DRAFT.md / .html
    Coverage_...md
```
`out\` is git-ignored.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Static run takes a bit on the 434 MB APK | The DEX/asset secret sweep is capped at 160 MB (recorded as *partial* coverage). Use jadx for exhaustive source review. |
| Dynamic areas all "blocked" | No emulator/adb configured. Start an Android 10+ emulator and set `dynamic.adb_serial`. |
| A tool shows "blocked/skipped" | Install jadx/apktool/syft/grype/adb/frida as needed — the agent records the gap and continues. |
| `0 Confirmed` | Expected — promote verified findings with `validation_cli`. |

## Safety & scope

Test only authorized assets inside an isolated VM / emulator. Non-destructive, benign probes only;
no account-affecting actions. Nothing is submitted to CERT-In by this tool.

## Tests

```powershell
pip install pytest; pytest -q
```
Covers the human-confirm gate, the manifest analyzer's finding logic, and an end-to-end run that
yields 0 Confirmed.

# VAPT-Agent — CERT-In OFFPST AI VAPT Agents

Claude-orchestrated **Vulnerability Assessment & Penetration Testing agents** built for the
CERT-In OFFPST practical skill test. Each agent discovers a target's attack surface, runs security
tooling through a safe broker, validates findings, scores them with **CVSS v4.0**, captures
reproducible evidence, and generates a report in the **CERT-In OFFPST format**.

This repository contains **two dedicated agents — one per testbed.** They are independent Python
projects; pick the folder for the testbed you are assessing.

| Agent | Testbed | Target surface | Guide |
|---|---|---|---|
| [`aibrowser-agent/`](aibrowser-agent/) | **Testbed 1 — AI Browser (desktop/server)** | desktop client + Dockerised search server + HTTP API + QR pairing | [README](aibrowser-agent/README.md) |
| [`aibrowser-apk-agent/`](aibrowser-apk-agent/) | **Testbed 1 — AI Browser (Android)** | the Android APK (OWASP MASVS/MASTG: manifest, signing, components, secrets, native libs; emulator dynamic) | [README](aibrowser-apk-agent/README.md) |
| [`modernpaint-agent/`](modernpaint-agent/) | **Testbed 2 — ModernPaint** | Windows thick client (Kafka client; optional Ghidra deep analysis) | [README](modernpaint-agent/README.md) |

> ℹ️ The repository root also contains other project files/directories that are **not** part of these
> agents. Everything documented here lives under `aibrowser-agent/`, `aibrowser-apk-agent/`, and `modernpaint-agent/`.

---

## Quick start (either agent)

```powershell
git clone https://github.com/Charan89k/VAPT-Agent.git

# pick one agent:
cd VAPT-Agent\aibrowser-agent        # or:  cd VAPT-Agent\modernpaint-agent

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# see what analysis tools are available on this machine
python -m aib_agent.cli list-tools --target-type native       # aibrowser-agent
# python -m certin_vapt.cli list-tools --target-type native    # modernpaint-agent
```

Then follow that agent's README for extracting the testbed, running an assessment, and confirming
findings. **On Linux/macOS or Git Bash, use `python3` and `source .venv/bin/activate`.**

---

## What both agents share

```
 Planner (Claude or deterministic, runs with no API key)
        v
 Policy & Tool Broker   — allowlist, list-arg commands, no shell, timeouts, approval gates, scope
        v
 Analyzers  — target-specific
        v
 Evidence engine  — SHA-256 hashes, per-finding manifests, timestamped screenshots
        v
 CVSS v4.0 scoring (validated library; AV:L default for local apps)
        v
 CERT-In OFFPST report  (+ coverage report, AI Browser)
```

**Design principles enforced in code:**
- **Discovery, validation, and scoring are separate.** A scanner alert or a crash is never
  auto-promoted to a confirmed vulnerability.
- **Human-confirmed only.** Automated analysis yields *Detected* leads; a human promotes them to
  *Confirmed* with evidence (strongest in the AI Browser agent's `validation_cli` gate).
- **No fabricated findings.** Missing tools / unreachable services are recorded as coverage, not
  invented results. A fresh unattended run reports **0 Confirmed** — by design.

---

## Prerequisites (summary)

- **Windows 10/11** (testbed binaries are Windows x64) — use an **isolated VM** for any dynamic step.
- **Python 3.12+**, **pip**, **Git**, **7-Zip**.
- **Optional, per target:** Docker Desktop (dynamic/container), Ghidra (native deep analysis),
  Trivy/Syft/Grype (container CVEs), Nmap, Sysinternals, FLOSS/ILSpy. Each agent degrades gracefully
  when a tool is absent.

---

## Safety & rules of engagement

- Test **only** assets you are authorized to assess, inside an **isolated VM**. Treat all downloaded
  testbed binaries as untrusted, deliberately-vulnerable material.
- The agents are **non-destructive**: benign probes only — no data modification, payments, or DoS.
- Scope (target paths/hashes, authorized hosts) is enforced from each agent's `config/scope.yaml`.
- **Confirmation is human-only.** Nothing is submitted to CERT-In by these tools.
- Per CERT-In rules, assessment details are confidential — keep forks/clones of this work access-controlled.

---

## Running the tests

From either agent folder:
```powershell
pip install pytest
pytest -q
```

See each agent's README for the complete workflow, command reference, environment matrix, and
troubleshooting.

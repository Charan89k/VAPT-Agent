# VAPT‑Agent

**An AI‑orchestrated, human‑gated vulnerability assessment agent for authorized CERT‑In OFFPST engagements.**

VAPT‑Agent drives a full static **and** dynamic security assessment of a target application, captures timestamped evidence for every finding, proposes CVSS v4.0 scores — and then **stops**. No finding is ever marked reproduced, and nothing is ever submitted, without a named human reviewing the evidence and running an explicit confirm. It is target‑agnostic: the first target is *ModernPaint* (OFFPST Testbed 2), but a new application is added as a config file, not a rewrite.

> ⚠️ **Authorized testing only.** This tool is for assessments you are authorized to perform, against the target's own loopback services, inside an isolated VM. All verification is benign (no destructive payloads). Nothing is sent to CERT‑In by the tool.

---

## Highlights

- **Static analysis** — format/packer ID (DIE), strings & decompilation (FLOSS/Ghidra), PE/imports/signature checks, dependency CVE scanning.
- **Dynamic analysis (first‑class)** — launches the app, waits for its embedded loopback server, and verifies each live `/api` control (authz, refund/credits integrity, password policy, license validation, token strength, cleartext transport) into real request/response **evidence**; optional ProcMon runtime capture + input‑handling battery.
- **Honest evidence pipeline** — every finding stays `Detected` with attached, timestamped evidence until a **human** confirms via `validation_cli`. Automated reviewer names are rejected by design; nothing self‑validates.
- **Conservative scoring** — CVSS v4.0 proposed from the captured evidence (local `AV:L` for a loopback desktop app), computed by a verified CVSS library, never hand‑waved.
- **Evidence & reporting** — mandatory naming/timestamp rules, SHA‑256 hashing, an assessor review pack, a production web console, and a draft PDF.
- **Safety broker** — every tool runs through an allowlist + parameter validation + approval + scope gate.

---

## Repository layout

```
orchestrator/     phase runner + each assessment phase (static, dynamic, windows, network, …)
  phase_dynamic.py    launch app → wait for server → verify live /api controls → findings+evidence
  phase2_static.py    static analysis
  validation_cli.py   the HUMAN confirm/reject gate
scoring/          CVSS v4.0 proposal agent, verify_controls (live control checks), verification_table
evidence/         evidence_writer (naming/timestamp/hash rules), auto_capture, screenshot
reports/          assessor report, coverage_summary (static vs dynamic), phase9 PDF report
broker/           tool registry + broker (allowlist / approval / scope enforcement)
agents/           research + tool‑scout agents (propose only; never auto‑install)
api/              FastAPI read‑only console (dashboard + report + PDF download)
targets/          per‑target config (modernpaint.yaml, _template.yaml) — add a new app here
vm/               Windows VM provisioning + native‑tool install scripts
scripts/          setup, migration, and per‑attack proof helpers
tests/            pytest suite
tools.yaml        the tool registry   •   schema.sql   •   deploy.sh   •   CLAUDE.md (methodology)
```

> The large native **tool arsenal** (Ghidra, ZAP, radare2, hashcat, …) is **not** committed — it is per‑machine. Install it with `vm/install_tools.ps1` (see below).

---

## Prerequisites

| | |
|---|---|
| **OS** | Windows 10/11 for the assessment host/VM (native tools + the GUI target). The Python agent itself runs on Windows, Linux, macOS, or WSL. |
| **Python** | 3.10+ (3.12 recommended) |
| **Anthropic API key** | required for the research / validation / reporting agents |
| **Shell** | Git‑Bash, WSL, or PowerShell on Windows |

---

## Quick setup (any machine)

```bash
git clone https://github.com/Charan89k/VAPT-Agent.git
cd VAPT-Agent
bash deploy.sh
```

`deploy.sh` is idempotent and does the **software** setup only: creates `.venv`, installs `requirements.txt`, scaffolds `.env` from `.env.example`, and verifies the DB schema. It never touches secrets.

Then finish the three per‑machine steps it prints:

1. **Add your key** to `.env`:
   ```
   ANTHROPIC_API_KEY=sk-ant-...        # you add this; it is gitignored, never committed
   NVD_API_KEY=                        # optional, speeds dependency scanning
   ```
2. **Install native tools** (Windows assessment host/VM only):
   ```powershell
   powershell -ExecutionPolicy Bypass -File vm/install_tools.ps1
   ```
3. **Point it at your target** — edit `targets/modernpaint.yaml` (or copy `targets/_template.yaml`) so `exe_path`, `app_dir`, and `runtime_dir` match where the app lives on your VM.

<details>
<summary>Manual setup (instead of <code>deploy.sh</code>)</summary>

```bash
python -m venv .venv
source .venv/bin/activate          # .venv\Scripts\activate on Windows PowerShell
pip install -r requirements.txt
cp .env.example .env               # then add ANTHROPIC_API_KEY
python -m scripts.migrate          # create/verify the SQLite schema
```
</details>

---

## Usage

Run from the repo root with the venv active.

**Full assessment (static → dynamic in one run):**
```bash
python -m orchestrator.orchestrator --target modernpaint --phases 2,3
```

**Dynamic stage on its own** (launches the app, waits for the loopback server, verifies live controls into findings+evidence):
```bash
python -m orchestrator.phase_dynamic --target modernpaint
# add --approve to also run the ProcMon capture + input‑handling battery
# add --no-launch to reuse an app/server you already have open
```

**Re‑verify live controls only** (benign, evidence‑producing):
```bash
python -m scoring.verify_controls
```

**Propose CVSS from the captured evidence** (proposals only — status is never changed):
```bash
python -m scoring.validation_agent
```

**The human gate — confirm or reject a finding** (the *only* way a finding becomes `Reproduced`):
```bash
python -m orchestrator.validation_cli show    modernpaint-BROKEN-ACCESS-ADMIN
python -m orchestrator.validation_cli confirm modernpaint-BROKEN-ACCESS-ADMIN \
    --by "<Assessor Name, Designation, Mobile>" \
    --note "<reproduction: steps + expected vs actual + impact>" \
    --cvss-from-proposal
```

**Coverage summary (static vs dynamic, per category):**
```bash
python -m reports.coverage_summary
```

**Web console** (dashboard + assessor report + PDF download):
```bash
uvicorn api.console:app --host 127.0.0.1 --port 8777
# then open http://127.0.0.1:8777/
```

---

## Safety model (non‑negotiable gates)

1. **Human‑in‑the‑loop.** Findings are created as `Detected`. Only a named human running `validation_cli confirm` can mark one `Reproduced`. Automated/agent reviewer names are rejected.
2. **Benign & loopback‑only.** Dynamic checks hit the target's own `127.0.0.1` server with harmless requests. Network‑scope tools refuse to run unless an authorized testbed IP is configured.
3. **Approval‑gated tools.** Medium‑risk captures (e.g. ProcMon) require an explicit `--approve`.
4. **Secrets stay local.** `.env` and the findings DB are gitignored. Tool proposals never auto‑install.
5. **Nothing auto‑submitted.** The tool never sends anything to CERT‑In; the report is a draft for a human to finalize.

---

## Adding a new target

Copy `targets/_template.yaml` to `targets/<your-app>.yaml`, fill in the paths and `app_class`, then run any phase with `--target <your-app>`. No code changes required. See `targets/README.md`.

---

## Methodology

The authoritative methodology, build order, and OFFPST handbook mapping live in **`CLAUDE.md`**. A running engineering journal is in **`BUILD_LOG.md`**.

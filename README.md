# VAPT-Agent

An AI-orchestrated **Vulnerability Assessment & Penetration Testing (VAPT)** agent for
Windows thick-client applications. It drives a controlled arsenal of real security
tools, performs **both static and dynamic** analysis, captures evidence, proposes
CVSS v4.0 scores, and drafts an assessment report — while keeping a **human in the
loop** for every confirmation.

Built and validated first against **ModernPaint** (CERT-In OFFPST Testbed 2), but the
core is **target-agnostic**: point it at any Windows application by adding a target
profile, no code changes.

---

## ⚠️ Authorized use only

This is a defensive security assessment tool. Run it **only** against applications you
are explicitly authorized to test, inside an **isolated, snapshot-based VM** with no
unnecessary network exposure. The included ModernPaint target is a deliberately
vulnerable application supplied for a sanctioned skills assessment. Using this tool
against systems you do not own or have written permission to test is prohibited.

**Built-in guardrails (do not remove):**
- No finding is ever marked `Reproduced`/Confirmed from code — a human confirms each one.
- Network-scope tools refuse to run unless `authorised_testbed_ips` is set.
- Proof-of-concept actions are benign; the original target binary is never modified.
- Nothing is ever auto-submitted or emailed anywhere.

---

## How it works

```
Deterministic recon (static)  ─┐
                               ├─► Research agent ─► proposes candidate findings
Dynamic runtime checks        ─┘        │
                                        ▼
                             Tool Broker (allowlist, approval + scope gates)
                                        │
                                        ▼
                     Evidence engine ─► findings DB ─► Validation agent (proposes CVSS)
                                        │
                                        ▼
                            Human confirms (validation_cli) ─► OFFPST report (draft only)
```

- **Static analysis** — examines the binary without running it (Detect It Easy, Ghidra,
  FLOSS/strings, signature, file enumeration, dependency scan).
- **Dynamic analysis (first-class)** — launches the app, waits for its embedded loopback
  server, and verifies each live local-API control (authorization, refund/credits
  integrity, password policy, license validation, token strength, cleartext transport)
  into real request/response **evidence**; plus optional ProcMon runtime capture,
  input-handling tests, and DLL search-order observation.
- **The tool broker** is the only component that executes anything; the orchestrator
  may only select a tool *by name* from `tools.yaml`.
- **Findings → evidence → validation → report** is one pipeline; only human-confirmed
  findings are scored and reported.

---

## Prerequisites

Install these on the machine (or VM) that will run the agent:

| Requirement | Notes |
|---|---|
| **Python 3.11+** | Add to PATH |
| **Git** | To clone / update |
| Security tools | Detect It Easy, Sysinternals (ProcMon, AccessChk), Ghidra + JDK, FLOSS, radare2, exiftool, Robber, DLLSpy |
| (Windows, for live-API/dynamic) | The target application itself, installed locally |
| (Optional) WSL | For Linux-only stego tools (zsteg, stegseek) if needed |

Tool installs for a fresh Windows VM are scripted in `vm/install_tools.ps1`.

> The large native tool arsenal (Ghidra, ZAP, radare2, hashcat, …) is **not** committed —
> it is per-machine. Install it with `vm/install_tools.ps1`.

---

## Quick start

```bash
git clone https://github.com/Charan89k/VAPT-Agent.git
cd VAPT-Agent

# one-command software setup: venv + dependencies + .env scaffold + database schema
bash deploy.sh         # idempotent; never touches secrets
```

`deploy.sh` creates `.venv`, installs `requirements.txt`, scaffolds `.env` from
`.env.example`, and verifies the DB schema. Then configure (see below) and run:

```bash
python -m scripts.migrate                                             # init DB (expect 7/7 tables)
python -m orchestrator.orchestrator --target modernpaint --phases 1,2 # static recon
```

<details>
<summary>Manual setup (instead of <code>deploy.sh</code>)</summary>

```bash
python -m venv .venv
source .venv/bin/activate          # .venv\Scripts\activate on Windows PowerShell
pip install -r requirements.txt
cp .env.example .env               # then add ANTHROPIC_API_KEY
python -m scripts.migrate
```
</details>

---

## Configuration

### 1. Secrets — `.env` (never commit this)

Copy `.env.example` to `.env` and fill it in:

```ini
ANTHROPIC_API_KEY=sk-ant-...       # required for the research/validation/reporting agents
ORCHESTRATOR_MODEL=claude-opus-5-5
VAPT_APPROVER_TOKEN=<a secret you choose>   # required for console approve/deny + settings
NVD_API_KEY=                       # optional — speeds up dependency scanning
DATABASE_URL=                      # optional — Postgres DSN; unset = SQLite (default)
VAPT_LOG_LEVEL=INFO
```

Generate an approver token with:
`python -c "import secrets; print(secrets.token_urlsafe(32))"`

`.env` and the findings database are gitignored and never leave the machine.

### 2. Target profile — `targets/<id>.yaml`

Each application gets its own profile. Example (`targets/modernpaint.yaml`):

```yaml
target_id: modernpaint
display_name: "Modern Paint"
exe_path: "C:\\Path\\To\\ModernPaint.exe"
app_dir: "C:\\Path\\To\\ModernPaint"
exe_name: "ModernPaint"
technology: unknown               # set automatically after static recon (dotnet|native)
project_id: "TLI-MP-2026-001"     # evidence-file naming prefix
workspace_root: "C:\\TLI_OFFPST\\ModernPaint"   # isolated evidence folder + DB
authorised_testbed_ips: []        # must be set before any network-scope tool runs
offpst_testbed_number: 2
report_deadline: "2026-12-06T23:59:59+05:30"
```

---

## Running an assessment (end to end)

```bash
# (activate the venv first: .venv\Scripts\activate  on Windows, or source .venv/bin/activate)

# 0. initialize the workspace + database
python -m scripts.migrate

# 1. STATIC recon (no API key needed)
python -m orchestrator.orchestrator --target modernpaint --phases 1,2

# 2. STATIC + DYNAMIC in one run
#    Dynamic launches the app and checks live controls into findings+evidence. For
#    ModernPaint the embedded local HTTP server is on-demand — open the
#    "Texture & Art Shop…" panel first, then:
python -m orchestrator.orchestrator --target modernpaint --phases 2,3 --no-launch
#    Add --approve to allow the gated dynamic tools (ProcMon capture, input tests).

#    Dynamic stage on its own (launch → wait for server → verify live controls):
python -m orchestrator.phase_dynamic --target modernpaint [--approve] [--no-launch]
#    Re-verify live controls only (benign, evidence-producing):
python -m scoring.verify_controls

# 3. AGENTIC flow (needs ANTHROPIC_API_KEY)
python -m agents.research_agent          # proposes candidate findings
python -m scoring.validation_agent       # proposes classification + CVSS (proposals only)

# 4. HUMAN confirmation (the gate — only after you've seen the evidence)
python -m orchestrator.validation_cli show    <finding_id>
python -m orchestrator.validation_cli confirm <finding_id> --by "<your name>" --note "steps; expected vs actual; impact" --cvss-from-proposal
python -m orchestrator.validation_cli reject  <finding_id> --by "<your name>" --reason "why it is not a real vulnerability"

# 5. REPORT (draft only — never submits)
python -m reports.coverage_summary       # static-vs-dynamic coverage per category
python -m reports.reporting_agent        # drafts the prose
python -m reports.phase9_report          # renders the OFFPST-format PDF
```

Evidence, tool outputs and the report are written under the target's `workspace_root`
(e.g. `C:\TLI_OFFPST\ModernPaint\`), organized into numbered folders.

---

## Web console

A read-only dashboard plus authenticated approve/deny and settings:

```bash
python -m api.console                 # serves http://127.0.0.1:8777
# or: uvicorn api.console:app --host 127.0.0.1 --port 8777
```

- Read-only views (status, phases, findings, evidence, runs) need no login.
- Approve/deny and the settings form require `VAPT_APPROVER_TOKEN`.
- View from another machine only over an **isolated host-only network** at `<vm-ip>:8777`.

---

## Using it on another computer or a new target

The agent is **target-agnostic** — you do not edit core code to assess a different app.

**On a new machine:**
1. Clone the repo and run `bash deploy.sh` (or the manual steps in it).
2. Create `.env` on that machine with its own `ANTHROPIC_API_KEY` and `VAPT_APPROVER_TOKEN`.
3. Edit the target YAML so `exe_path` / `app_dir` / `workspace_root` match where the app
   is installed **on that machine**.
4. `python -m scripts.migrate`, then run the phases as above.

**For a new application:**
1. Copy `targets/_template.yaml` to `targets/<new_id>.yaml` and fill it in (its own
   `project_id`, `workspace_root`, and `authorised_testbed_ips`).
2. Run with `--target <new_id>` (or set the `VAPT_TARGET` env var).
3. Each target gets its own isolated workspace and database, so evidence and findings
   never mix between applications.

Shared across all targets: `tools.yaml`, `broker/`, `orchestrator/`, `evidence/`,
`scoring/`, `schema.sql`. Target-specific: the YAML profile only. A very different kind
of app (e.g. one with an Android or container component) needs new tool categories in
`tools.yaml`, not a rewrite — see `targets/README.md`.

For a clean, reproducible run on a fresh VM snapshot, use `vm/clean_bootstrap.sh`.

---

## Repository layout

```
orchestrator/      # phase runners + the CLI entrypoint + validation/approval CLIs
  phase2_static.py     # static analysis
  phase_dynamic.py     # launch app → wait for server → verify live controls → findings+evidence
  validation_cli.py    # the HUMAN confirm/reject gate
agents/            # research agent (candidate-finding generation) + tool scout
scoring/           # validation agent, CVSS v4.0 scoring, verify_controls, verification_table
reports/           # OFFPST report generator + prose drafting + coverage_summary
broker/            # tool broker, tool registry, approvals
evidence/          # evidence writer + auto_capture + screenshot capture
api/               # FastAPI console + dashboard
scripts/           # migrate, static extractors, proof harnesses, utilities
vm/                # VM setup, tool install, sync, clean-bootstrap scripts
targets/           # per-application profiles (modernpaint.yaml, _template.yaml)
tests/             # unit tests (broker gates, validation, console, hardening)
tools.yaml         # the tool registry (the only commands the broker may run)
schema.sql         # database schema
config.py          # target loader (target-agnostic)
deploy.sh          # one-command setup
CLAUDE.md          # full project context + methodology + ground rules
```

---

## The gates (why this is a trustworthy tool)

1. **Human confirmation** — findings reach `Reproduced`/Confirmed only when a person runs
   `validation_cli confirm` after reviewing real evidence. No auto-confirmation; automated
   reviewer names are rejected.
2. **Scope enforcement** — network-scope tools refuse without `authorised_testbed_ips`.
3. **Benign PoCs** — no destructive testing; the original target binary is never modified.
4. **No auto-submission** — reports are drafted and stop; a human submits.

These hold through every stage and must never be weakened.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `migrate` shows < 7 tables | DB not initialized — re-run `python -m scripts.migrate` |
| Agentic flow: "API key missing" | Run from the repo root with the venv active; key in `.env`, not `.env.example` |
| Console approve/settings rejected | `VAPT_APPROVER_TOKEN` not set in the console's environment |
| Live `/api` checks find nothing | The app's local server is on-demand — open its Shop/server panel first, then `--phases 3 --no-launch` |
| A network tool refuses to run | `authorised_testbed_ips` is empty — by design; set it only when a network test is authorized |
| "tool not found" | The binary isn't on PATH / `required_binary` unmet — see `vm/install_tools.ps1` |

---

## License & disclaimer

Provided for authorized security assessment and educational use only. The authors accept
no liability for misuse. You are responsible for ensuring you have explicit authorization
for any system you test.

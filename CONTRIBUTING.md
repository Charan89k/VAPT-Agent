# Contributing & Team Setup — VAPT-Agent

A short guide for the team to set up, run, and safely extend the two agents.

## Repository

Two independent Python agents, one per OFFPST testbed:
- `aibrowser-agent/` — Testbed 1 (AI Browser); package `aib_agent`.
- `modernpaint-agent/` — Testbed 2 (ModernPaint); package `certin_vapt`.

Work inside the agent folder you're assessing. Each has its own `README.md` with the full workflow.

## Local setup

```powershell
git clone https://github.com/Charan89k/VAPT-Agent.git
cd VAPT-Agent\aibrowser-agent          # or modernpaint-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install pytest
pytest -q
```
Linux/macOS: use `python3` and `source .venv/bin/activate`.

## Run environments

- **Static analysis** (parsing binaries) is safe on any workstation.
- **Dynamic testing** (launching the testbed, the search server, ModernPaint's Kafka client) must run
  **only inside an isolated VM**. Treat all testbed binaries as untrusted, deliberately-vulnerable.
- Point each run at its own `--out out\<env-name>` folder so environments can be compared.

## Golden rules when extending an agent

1. **Only the broker runs tools.** Never call `subprocess`/`os.system` from an analyzer. Add tools to
   `config/tool_registry.yaml` (list-form argv, no shell, a timeout, a risk/approval level) and invoke
   them with `ctx.broker.run(...)`. The broker rejects shell metacharacters and enforces scope + gates.
2. **Automated code emits `Detected` only.** Never set a finding's confidence to Validated/Reproduced.
   Promotion is human-only (AI Browser: `validation_cli` → `validation/state_machine.py::promote`).
3. **Never report the agent's own directories.** Directory/DLL-hijack findings must reference the
   target's real install path, not `out/` or the download folder.
4. **Coverage ≠ findings.** If a check was skipped/blocked/needs a human, record it on the coverage
   object (AI Browser) or document it — don't pad the findings table.
5. **Evidence or it didn't happen.** Attach real evidence (`ctx.evidence.capture_*`) to every finding;
   screenshots must carry a timestamp + URL/IP.
6. **CVSS from evidence.** Propose metrics with `propose_metrics(...)`; keep `AV:L` for local desktop
   issues (never auto `AV:N`). Scoring uses the validated `cvss` library.

### Adding an analyzer (sketch)
- Create `analyzers/<name>.py` with `def analyze(ctx) -> list[Finding]`.
- Register it in `analyzers/base.py::_registry()` and add its name to the planner's phase list.
- Return `Detected` findings; record coverage for anything you couldn't conclusively check.

## Do NOT commit

`out/` (runs, findings DB, evidence, reports), `config/scope.yaml`, `*.secret`, `*.db`, the testbed
binaries, and any credential. These are covered by `.gitignore` — keep it that way. Run a quick check
before pushing:
```powershell
git grep -nIiE "password|secret|api[_-]?key|token" -- . ":(exclude)*.example*"
```

## Branch / PR flow

```powershell
git checkout -b feature/<short-name>
# ...changes + tests...
pytest -q
git commit -m "..."
git push -u origin feature/<short-name>
```
Open a PR for review; keep `main` runnable (tests green).

## Safety & scope

Test only authorized assets inside the VM. The agents are non-destructive (benign probes only).
Nothing is submitted to CERT-In by these tools, and assessment details are confidential.

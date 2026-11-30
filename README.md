# VAPT AI Assessment Agent

A target-agnostic, AI-orchestrated vulnerability assessment agent built for
CERT-In's OFFPST empanelment exercise. **ModernPaint.exe (Testbed 2) is the
first target** used to build and validate this agent — the architecture is
written so a second target (e.g. Testbed 1, "AI Browser") can be added
later as a config file, not a rewrite. See `targets/README.md`.

Full project context, the authoritative TLI methodology, and the build plan
live in `CLAUDE.md` at the repo root — **read that first.** This README is
just the quickstart.

## Status (honest, as of scaffolding)

- **Working now:** tool registry + broker (executes real commands with
  allowlist/approval/scope enforcement), SQLite schema, evidence writer with
  the mandatory naming/timestamp rules, Phase 1 (discovery) and Phase 2
  (static analysis / technology ID) fully wired end to end.
- **Stubbed, not yet built:** Phases 3–9 (dynamic testing, Windows security,
  local storage, network, dependencies, validation, CVSS scoring, report
  generation). `orchestrator/orchestrator.py` points to exactly where each
  one plugs in. This is real, multi-day work — don't expect it finished
  overnight; the goal for now is a provably-working foundation plus Phases
  1–2 actually running against the real binary.

## Quickstart

```bash
python -m venv .venv
source .venv/bin/activate        # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
cp .env.example .env             # fill in ANTHROPIC_API_KEY
```

1. **Edit `targets/modernpaint.yaml`** — set `exe_path` and `app_dir` to
   where ModernPaint.exe actually lives on your Windows assessment VM.
2. **Run the workspace setup script ON THE WINDOWS VM** (this creates the
   fixed 12-folder evidence structure and records the baseline):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/setup_workspace.ps1 -ExePath "C:\Path\To\ModernPaint.exe"
   ```
3. **Run Phases 1–2** (from the repo root, on the machine that can reach
   the target — likely the Windows VM itself, or via a remote shell):
   ```bash
   python -m orchestrator.orchestrator --target modernpaint --phases 1,2
   ```
4. Check `C:\TLI_OFFPST\ModernPaint\02_Application_Discovery\` and
   `03_Static_Analysis\` for the JSON summaries, and
   `10_Tool_Outputs\` for every raw tool log.

## Windows testbed VM (Linux host)

The broker runs every tool as a local subprocess, so the agent runs **inside**
a Windows VM. `vm/vm.sh` builds one with user-mode libvirt (no sudo):
Win11 + UEFI Secure Boot + TPM 2.0, SATA disk and e1000e NIC (inbox drivers),
user-mode NAT networking (nothing on your LAN can reach the guest).

1. Get a Windows 11 ISO (Microsoft's download page or the Enterprise evaluation).
2. Create the VM. This also builds a payload CD (`MPPAYLOAD`) holding a copy of
   ModernPaint.exe, its host-side SHA-256, and this agent (no `.env`):
   ```bash
   vm/vm.sh create ~/Downloads/Win11.iso
   vm/vm.sh console
   ```
3. Install Windows, then in a PowerShell inside the VM (admin not needed):
   ```powershell
   powershell -ExecutionPolicy Bypass -File D:\guest_setup.ps1   # D: = the MPPAYLOAD CD
   ```
   It copies the exe to `C:\ModernPaint\` (read-only, hash-verified against the
   host), the agent to `C:\vapt-agent`, and runs `scripts/setup_workspace.ps1`.
4. Install Python + every tool below in one go (one UAC prompt; winget, pinned-hash
   zips for Ghidra/Dependency-Check, signature-checked Sysinternals; log goes to
   `01_Testbed_Preparation\tool_install.log`):
   ```powershell
   Start-Process powershell -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File C:\vapt-agent\vm\install_tools.ps1'
   ```
   Then shut Windows down and:
   ```bash
   vm/vm.sh snapshot clean     # baseline for every run
   vm/vm.sh revert clean       # back to it before a fresh dry run
   ```
   After changing agent code on the host: `vm/vm.sh payload` swaps in a fresh CD.

Defaults (override via env): `VM_DIR=~/VMs/modernpaint-testbed`, 8 GB RAM,
4 vCPUs, 64 GB thin disk (~25-30 GB used after install).

## Required external tools (install on the Windows VM)

| Tool | Used in | Required binary name |
| --- | --- | --- |
| Detect It Easy | Phase 2 | `diec.exe` |
| Sigcheck | Phase 2 | built into PowerShell (`Get-AuthenticodeSignature`) |
| ILSpy CLI | Phase 2 (.NET only) | `ilspycmd` |
| Ghidra | Phase 2 (native only) | `analyzeHeadless` |
| Process Monitor | Phase 3 | `Procmon.exe` (Sysinternals) |
| AccessChk | Phase 4 | `accesschk64.exe` (Sysinternals) |
| TCPView / Wireshark / Nmap | Phase 6 | `tshark`, `nmap` on PATH |
| OWASP Dependency-Check | Phase 7 | `dependency-check.bat` |

Not every tool needs to be installed before Phase 1–2 work — install as you
reach each phase.

## Repo layout

```
CLAUDE.md               <- read this first: full project context + build order
tools.yaml               <- tool registry (target-agnostic)
schema.sql                <- SQLite schema
config.py                  <- loads a target profile (targets/<id>.yaml)
db.py                        <- opens/initialises the per-target SQLite DB
broker/
  registry.py                 <- loads + validates tools.yaml
  tool_broker.py               <- the only thing that executes commands
evidence/
  evidence_writer.py           <- naming convention + mandatory timestamp rule
orchestrator/
  phase1_discovery.py          <- WORKING
  phase2_static.py              <- WORKING
  orchestrator.py                <- CLI entrypoint, phases 3-9 stubbed
scoring/                          <- Phase 8: CVSS v4.0 scoring (to build)
reports/                           <- Phase 9: OFFPST PDF generation (to build)
scripts/
  setup_workspace.ps1               <- run first, on the Windows VM
targets/
  modernpaint.yaml                    <- Testbed 2 profile (edit exe_path/app_dir)
  README.md                             <- how to add Testbed 1 ("AI Browser") later
```

## Safety / scope rules (do not relax these)

- The broker refuses any network-scope tool (`nmap`, `wireshark capture`)
  until `authorised_testbed_ips` is set in the target's YAML.
- Medium/high-risk tools (ProcMon start, Ghidra, Wireshark, Nmap) require
  explicit `approved=True` — never auto-approve these in a loop.
- Never modify or replace the original supplied executable unless a test
  specifically requires it and is authorised.
- This agent targets an authorised, sandboxed CERT-In OFFPST testbed. The
  same safety posture (approval gates, scope checks, no destructive
  testing) applies to every future target added here — this is standard
  VAPT hygiene, not special-cased for any one application.

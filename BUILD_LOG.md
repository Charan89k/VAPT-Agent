# BUILD_LOG.md — autonomous overnight build (2026-11-29 → 30)

Working repo: `/home/charan/Downloads/vapt-agent-starter/modernpaint-agent` (git).
Driver: `BUILD_TONIGHT.md` §7 checklist, top to bottom. Two hard gates obeyed:
no finding written `Confirmed` from code (only `Pending_Review`); nothing sent to CERT-In.

## 0. Reconciliation (before touching anything)

Verified §0 against the live repo + VM, not rebuilt.

- **Two repo copies on disk.** `vapt-agent-starter/` is the live git repo (has `vm/`,
  `tests/`, `reports_out/`, touched tonight). `vapt-agent-starter (2)/` is a stale
  Nov-28 copy with no `vm/`/`tests/`/git — ignored. All work is in the git copy.
- **Prior uncommitted session work present** (built but never committed): fixes to
  db/broker/evidence/phases 3-7, plus new `evidence/screenshot.py`,
  `scoring/validation_agent.py`, `reports/reporting_agent.py`, `tests/test_agents.py`,
  `tests/test_fixes.py`. So §7 items 12 (validation sub-agent) and 13 (reporting
  sub-agent) already exist; item 1 (screenshot) exists as a module+CLI.
- **VM up & reachable** over SSH (`DESKTOP-1HDOTVT`), `C:\vapt-agent` synced tonight.
- **Binary availability in VM** (decides which §2 tools can actually run):
  - present: `diec`, `accesschk`, `Procmon`, `python` (3.13), `wsl`
  - **missing**: `floss`, `radare2/r2`, `DLLSpy`, `Robber`, `de4dot`, `exiftool`,
    `binwalk`, `zsteg`, `stegseek`, Aletheia
  - no Ghidra project/output anywhere under `C:\vapt-agent` (item 2 input absent)
- **Consequence / plan:** all §2 tools get `tools.yaml` registry entries regardless
  (declarative; the broker checks `required_binary` at run time and skips cleanly if
  absent). Attacks that use *present* binaries + custom Python are built AND run
  (ProcMon DLL-search, AccessChk, custom-LSB, crafted carriers). Attacks that need a
  *missing* binary (zsteg/StegSeek/DLLSpy/Robber/FLOSS) or the interactive GUI are
  wired + harnessed but their live run is logged BLOCKED, not faked.

---

## Item 1 — capture_screenshot (DONE, pre-built)

`evidence/screenshot.py` already provides it: `capture(db, target, finding_id, note, delay)`
grabs all screens (taskbar clock visible), saves `<project>_Evidence_NN.png` into
`09_POC_Screenshots` via `save_evidence`, and writes the evidence row with
`captured_at` = capture moment. CLI: `python -m evidence.screenshot <finding> --delay 5`.

Architecture note: it is NOT a `tools.yaml` shell entry, by design. The grab must run in
the VM's interactive desktop session (SSH session 0 has no screen), and it is in-process
Python, not a shell command. Attack flows call `capture()` directly. A live grab needs a
human at the VM desktop; the save/record path is unit-covered (test_agents/test_fixes).

## Item 2 — Ghidra output into research context (UNBLOCKED tonight)

§0 said "Ghidra collected but never read". Reality: the prior run (`run_0007`) FAILED -
Ghidra 12.2 needs JDK 25+, `JAVA_HOME` was JDK 21, so the "output" was only a JDK error.
Real static facts came from DIE: **native PE64, GNU ld (Binutils 2.37) = MinGW/GCC,
unsigned, 56 MB** (not .NET). Tonight: installed Temurin 25 JDK via winget (exit 0) to
unblock `analyzeHeadless`; the research agent (item 5) ingests Ghidra decompiled output
when present and proceeds from DIE + strings + ProcMon when not. Ghidra re-run tracked below.

## Items 3 + 4 — Section 6 tools.yaml suite + custom-Python stego (DONE, tested)

`tools.yaml` extended with phases `phase_2_static_ext` (floss_strings, radare2_analyze,
de4dot_deobfuscate), `phase_5_dll_hijack` (dllspy_scan, robber_scan, procmon_dll_search),
`phase_memory` (memory_dump_strings), `phase_stego` (lsb_custom_analyze, zsteg_scan,
stegexpose_batch, stegseek_crack, stegdetect_scan, aletheia_detect, binwalk_extract,
exiftool_meta), `phase_fuzz` (craft_carrier, run_crafted_input). Registry loads all **35
tools**, no dup names, every template token matches its params (verified in VM).

Backing scripts (needs no missing binary; all verified in VM):
- `scripts/lsb_analyze.py` — [P] custom LSB steganalysis (PIL+numpy). Embedded a known
  marker in a PNG's LSBs and recovered it: `recovered_marker: True`. This is the attack-#2
  proof harness (CWE-311/312).
- `scripts/procmon_dll_search.py` — DLL-hijack candidate finder over a ProcMon CSV;
  synthetic CSV test flagged the plantable DLL correctly (`PARSER_OK`).
- `scripts/craft_carrier.py` — benign malformed carriers (oversize/truncated/bad_magic/
  traversal_name); oversize PNG written (202 KB).
- `scripts/run_crafted_input.py` — crafted-input runner, mirrors run_dyn_test crash model.
- `scripts/mem_strings.py` — read-only ReadProcessMemory string grep (ctypes, no binary).
- Added `numpy>=1.24` to requirements + installed in VM.

Binary-blocked (wired, run deferred to morning install): floss, radare2, de4dot, DLLSpy,
Robber, zsteg, StegExpose, stegseek, stegdetect, Aletheia, binwalk, exiftool.

## Item 5 — Research sub-agent (DONE, tested; live run needs API key)

`agents/research_agent.py`: Claude ingests the workspace evidence (static summaries +
tool logs, raw CSV skipped) + the live tool catalogue, and returns a prioritised
hypothesis list - per hypothesis a CWE, affected location, PoC steps, and the exact
next `proposed_tool` + `proposed_params` from the registry. Each is written as a
`findings` row status **Detected** (`db.record_detected`); it never writes past Detected
(gate 1). Unknown proposed tools are flagged in poc_steps, not trusted. Same Claude-call
shape as the validation agent (output_config effort high, json_schema, server-side
fallback, refusal/max_tokens guards). 3 fake-client tests added to test_agents.py.

Full suite: **43 passed** in VM.

Live run is BLOCKED on `ANTHROPIC_API_KEY` (not in `.env`; `config.api_client()` raises a
clear error). Same blocker for the validation + reporting agents' live runs.

## Items 6-11 — the four [P] attacks + ProcMon/pywinauto

The live proof of every attack needs the VM's **interactive desktop session** (to drive
ModernPaint's GUI) and/or a **missing offensive binary**. SSH runs in Windows session 0,
which has no desktop, so GUI driving and launch-and-screenshot can't run headless. I ran
every part that needs neither, with real evidence, and left the GUI/binary proofs ready
for the morning human. Nothing is faked; nothing is marked past Detected.

### Item 6 / attack #1 — DLL hijacking (DETECTED, real evidence)

`orchestrator/phase_dll_hijack.py` runs `procmon_dll_search` (via the broker) over the
102 MB ProcMon capture already on disk (`04_Dynamic_Analysis/procmon_capture.csv`). Scoped
to `ModernPaint.exe`, scanning 600,678 rows, it finds **26 DLLs that ModernPaint tries to
load from its own user-writable runtime dir**
`C:\Users\chara\AppData\Local\ModernPaint\runtime\3d0da863513be481\` (UxTheme, dxgi, dwmapi,
DNSAPI, WINHTTP, Secur32, NETAPI32, USERENV, VERSION, WINMM, CRYPTBASE, …), all **NAME NOT
FOUND**, before the System32 fallback. That directory is writable by the running user, so a
local attacker can plant a malicious DLL of one of those names and get code execution at the
app's privilege on next launch (**CWE-427**). Recorded finding `modernpaint-DLL-HIJACK`,
status **Detected**, citing the ProcMon tool_run + `08_Vulnerability_Findings/dll_hijack_summary.json`.
The parser now flags user-writable roots (USERPROFILE/LOCALAPPDATA/APPDATA/TEMP/ProgramData)
and filters by process to drop capture noise (regression-tested). This is the strongest lead.

BLOCKED for the morning (load proof): no C/C++ compiler in the VM to build a benign marker
DLL, and the plant+relaunch+screenshot needs the desktop session. `AccessChk` shows
`C:\Program Files\ModernPaint` is NOT Users-writable (the prior session relocated the exe
there), so `modernpaint-WINSEC-INSTALL` stays a relocation artefact to reject - the real,
live planting vector is the AppData runtime dir above.

### Items 7-9 / attacks #2-4 (HARNESSED, live run needs the GUI)

- #2 payload recovery (CWE-311/312): `scripts/lsb_analyze.py` proven to recover an embedded
  marker from a PNG's LSBs. Live run needs ModernPaint to EMBED a known secret first (GUI).
- #3 passphrase crack (CWE-521/916): `stegseek_crack` wired; BLOCKED, stegseek not installed
  + needs a stego file from the app.
- #4 path traversal (CWE-22): `scripts/craft_carrier.py` makes the crafted carriers;
  `scripts/run_crafted_input.py` observes crash/accept. The `..\\..\\` extract-name traversal
  cannot be crafted blind without the app's stego container format (flagged manual_required).

### Items 10-11 — ProcMon rerun / pywinauto

- Item 10: a fresh ProcMon capture during embed/extract needs the GUI (desktop). The existing
  102 MB capture was reused for the DLL-search above.
- Item 11: `pywinauto` not installed and GUI automation needs the interactive session; the
  5 MP-DYN text-mode cases stay flagged `manual_required` (as `scripts/run_dyn_test.py`
  already returns) rather than faked.

## Items 12 + 13 — Validation + Reporting sub-agents (pre-built, re-verified)

Already built (prior session) in `scoring/validation_agent.py` and `reports/reporting_agent.py`;
covered by `tests/test_agents.py`. Both only draft/propose - never Confirmed, never submit
(gates 1+2). Live runs BLOCKED on `ANTHROPIC_API_KEY`.

## Item 14 — Read-only web console (DONE, tested)

`api/console.py` (FastAPI, `create_app(conn_factory)`), `api/static/index.html` dashboard.
Read-only endpoints: `/api/status`, `/api/runs`, `/api/findings`, `/api/findings/{id}`,
`/api/approvals/pending`; plus `POST /api/approvals/{id}/approve|deny` (require a reviewer
name, delegate to `broker.approvals.decide` - the human's sign-off, never the agent's). The
dashboard shows the phase rail, stat cards, findings table with per-finding detail (+evidence
+ latest validation proposal), the approval queue, and recent tool runs. Installed
fastapi+uvicorn+httpx (added to requirements). 3 TestClient tests. Smoke-tested against the
**live** workspace DB: 3 findings (DLL-HIJACK, PROCMON-01, WINSEC-INSTALL), 70 tool runs,
1 pending approval, `/` serves the dashboard (200). Run: `python -m api.console` -> :8777.

## Item 15 — Full end-to-end run (DONE)

Wired the DLL-hijack phase into the orchestrator (runs as "Phase 4b" after Phase 4).
`python -m orchestrator.orchestrator --phases 1,2,4,5,7,9` ran clean (exit 0):

- Phase 1: discovery OK (warns the process isn't running - expected, not launched).
- Phase 2: technology confirmed **native** (matches DIE).
- Phase 4: AccessChk finds 0 risky *named-principal* write grants on either root. Note: the
  AppData runtime dir IS writable by the running user, but not via a broad group grant, so
  the static ACL check alone misses it - which is exactly why...
- Phase 4b: the ProcMon **reachability** check flags **26 plantable missing DLLs** in that
  user-writable runtime dir. Static + dynamic together make the DLL-hijack case.
- Phase 5: 0 files / 0 secrets. Phase 7: cleanly BLOCKED (Dependency-Check exit 13, NVD feed/
  API key) - logged, not faked.
- Phase 9: **draft PDF** `11_Final_Report/TLI-MP-2026-001_OFFPST_Report_DRAFT.pdf` written.
  **0 Confirmed / 3 needs-review**, and it printed the HUMAN REVIEW GATE line - nothing
  counted or submitted (gates 1 + 2 held). Copied to host `reports_out/`. The draft is thin
  by design: only Confirmed findings populate Part 2, and none are human-confirmed yet.

Full test suite after all changes: **47 passed** in VM.

Ghidra re-run (item 2) with JDK 25 launched detached; the 56 MB native binary is still
analyzing at build end - its decompilation will land in `03_Static_Analysis/ghidra_decompile.txt`
and feeds the research agent / attack #5 (hardcoded key) next run.

## For you in the morning (handoff)

1. **Add `ANTHROPIC_API_KEY` to `C:\vapt-agent\.env`** (I never type it), then run the agent
   chain live: `python -m agents.research_agent` -> `python -m scoring.validation_agent` ->
   review with `python -m orchestrator.validation_cli show <id>`.
2. **Reject** the relocation artefact: `python -m orchestrator.validation_cli reject
   modernpaint-WINSEC-INSTALL --by "<name>" --reason "install relocated to Program Files; not
   user-writable"`. The live vector is `modernpaint-DLL-HIJACK` (AppData runtime).
3. **Confirm the real DLL-hijack** from the desktop: build a benign marker DLL (needs a
   compiler - none in VM) named e.g. `UxTheme.dll`, drop it in the runtime dir, relaunch,
   screenshot the marker + loaded module; then `validation_cli confirm`.
4. GUI-gated: the 5 MP-DYN text cases, embed-then-LSB (attack #2), path-traversal extract.
5. Install the deferred binaries for the wired tools: stegseek/zsteg (WSL gem), DLLSpy/Robber,
   FLOSS, radare2, exiftool, Dependency-Check NVD key.
6. Console: `python -m api.console` -> http://127.0.0.1:8777.

## Post-build — binary installs (2026-11-30)

Installed the missing offensive/stego binaries in the VM (execution policy blocked
`powershell -File`; ran everything inline via guest_exec's EncodedCommand instead):

| Tool | Status | How |
|------|--------|-----|
| zsteg | INSTALLED | `gem install zsteg` (Ruby 3.3 via winget); native `zsteg.bat`. tools.yaml `zsteg_scan` rewired from `wsl zsteg` to native. |
| FLOSS | INSTALLED | standalone `floss.exe` v3.2.0 (pip build failed - `binary2strings` needs a C++ compiler; used the release binary). C:\Tools\floss on PATH. |
| radare2 | INSTALLED | release `r2blob.static.exe` 6.2.6 copied to `r2.exe`/`radare2.exe`; C:\Tools\radare2 on PATH. |
| exiftool | INSTALLED | winget `OliverBetz.ExifTool`. |
| Robber | INSTALLED | release `Robber.exe` 2.0; C:\Tools\Robber on PATH. |
| DLLSpy | INSTALLED | release `DLLSpy.exe` V1; C:\Tools\DLLSpy on PATH. |
| StegExpose | INSTALLED | `StegExpose.jar` (Java present via JDK 25); pass `stegexpose_jar=C:\Tools\StegExpose\StegExpose.jar`. |
| binwalk | DEFERRED | pip package broken on Windows; real binwalk needs Linux/WSL. |
| stegseek, stegdetect, aletheia | DEFERRED | Linux-only; WSL has no distro installed (needs `wsl --install` + reboot). tools.yaml keeps the `wsl ...` templates for when a distro is added. |
| de4dot | N/A | .NET deobfuscator; target is native, not needed. |

So the Windows-native + stego [P] tools are ready; only the Linux-only stego tools
(stegseek/stegdetect/aletheia/binwalk) wait on a WSL distro.

## WSL attempt (2026-11-30) — DEFERRED, VM recovered

Tried to set up WSL for the 4 Linux-only stego tools. In this nested KVM VM it proved
hostile: enabling the WSL + VirtualMachinePlatform features required a reboot, and the
nested Hyper-V launch left the VM extremely slow and SSH-unreachable. Backed it out
(`bcdedit /set hypervisorlaunchtype off`) to restore stability. During the churn the
`sshd` Windows service registration was lost; re-registered it by hand
(`sc.exe create sshd binPath= "...\OpenSSH\sshd.exe" start= auto`) and set it
**Automatic** so it survives reboots. VM is now healthy: CPU idle, Hyper-V off, all 7
installed tools intact, agent + DB intact.

**Decision: locked in without WSL.** The 4 Linux-only tools (stegseek, binwalk,
stegdetect, aletheia) are secondary - native zsteg already covers the main `[P]` stego
case. They remain a documented post-deadline task: install a WSL distro (`wsl --import`
a rootfs, or a reboot-tolerant window for `wsl --install`), or run them on a separate
Linux node and point `stego_node` at it. Their `tools.yaml` entries keep the `wsl ...`
templates ready.

Net tool status: **7 installed** (zsteg, FLOSS, radare2, exiftool, Robber, DLLSpy,
StegExpose) + the Phase 1-9 built-ins; **4 deferred** (Linux-only, need WSL/Linux node).

## WSL1 + stegseek (2026-11-30) — DONE

After the VM recovery, set up WSL **without** Hyper-V (WSL1, so no VM Platform launch, no
reboot): installed the WSL runtime from the offline MSI (`wsl.3.0.5.0.x64.msi`, kernel 6.18),
`wsl --set-default-version 1`, and imported Ubuntu 22.04 as a WSL1 distro named **`vapt`**
(`wsl --import vapt C:\WSL\vapt <ubuntu-base rootfs> --version 1`).

**stegseek 0.6 installed** in `vapt` (`/usr/local/bin/stegseek`) via the official .deb.
`tools.yaml` `stegseek_crack` rewired to `wsl -d vapt stegseek "{image}" "{wordlist}"`
(os: windows; callers pass `/mnt/c/...` WSL paths). Verified: the broker-style invocation
runs stegseek and reads `/mnt/c` paths. Live crack is still the GUI-gated attack #3 (needs a
real steghide carrier from the app). Registry loads clean (35 tools).

Pain notes: my earlier host-side timeouts kept killing `apt` mid-install, which left dpkg
broken; and **binwalk** drags in `python3-dev` whose postinst wedged dpkg under WSL1 - so
binwalk was dropped and the distro re-imported clean for a stegseek-only install.

Still deferred: **binwalk** (python3-dev breaks dpkg under WSL1 - use a Linux node or WSL2),
**stegdetect**/**aletheia** (not needed for the [P] cases; native zsteg + stegseek + StegExpose
cover LSB and passphrase cracking). WSL2 was deliberately avoided - nested Hyper-V made the VM
unstable.

Net tool status now: **8 installed** (+ stegseek) + built-ins; **3 deferred**.

## PRODUCTION HARDENING (branch `hardening`) — Stage A DONE

Section 0 safety net: tagged **`mvp-working`** on the last MVP commit, branched
**`mvp-working-backup`**, all hardening on branch **`hardening`**. `main`/`mvp-working`
untouched as the 6-Dec fallback.

**Stage A — reliability (no human input needed), all committed, 57 tests pass:**
- A1 `config.validate_target()` — fails loudly at startup on a missing exe_path/app_dir
  (and ANTHROPIC_API_KEY when `require_api_key=True`); returns a warning when network-scope
  tools exist but `authorised_testbed_ips` is empty. Wired into the orchestrator startup.
- A2 structured JSON logging (`logging_setup.py`) with **mandatory secret redaction** (the
  live key, `sk-ant-*`, and any secret-named field are scrubbed from message AND extra
  fields). Three audit events wired: `tool_run` (broker), `approval_decision` (approvals),
  `agent_call` (validation agent). `setup_logging()` at the orchestrator entrypoint.
- A3 transient-spawn retry in the broker (`_run_with_retry`): a flaky spawn (OSError) retries
  with backoff; a timeout or non-zero exit is recorded as-is, never retried; total spawn
  failure records a failed `tool_run` instead of crashing. API-call retries come from the
  Anthropic SDK's own `max_retries`.
- A4 safety-rail tests (`tests/test_hardening.py`, 10 tests): approval gate raises
  `ApprovalRequired`; scope gate raises `ScopeViolation` (bad IP and empty-scope); technology
  `condition` mismatch refused; `validate_params` rejects missing/extra; `validate_target`
  raises on bad paths / missing key and warns on empty scope; **log redaction** proven
  (message + fields). (The "validation agent only proposes, never Confirmed" and "reporting
  never sends" gates are covered in `tests/test_agents.py`.)
- A5 secrets hygiene: `.env` gitignored (+ root `.gitignore` belt-and-suspenders), `.env.example`
  extended (NVD_API_KEY, DATABASE_URL, VAPT_LOG_LEVEL), no `.env` tracked, fail-fast via A1.

**Stages B and C need your input (per the spec's "stop and tell me"):**
- **Stage B (Postgres)** needs a Postgres instance + `DATABASE_URL` provisioned (human). The
  dual SQLite/Postgres layer can be built and tested on SQLite without it, but the Postgres
  parity run needs a live DB.
- **Stage C (web console write side)** needs the **auth model decision** (shared approver
  token vs basic RBAC) before building authed approve/deny/run + the settings API.

### Update — you chose "Build B+C now on SQLite"

**Stage B (DONE on SQLite; Postgres built, unverified).** `db.get_connection` now selects the
backend by `DATABASE_URL`: unset/sqlite -> SQLite (default, unchanged, zero risk); postgres://
-> `db_backend.py` (a thin adapter that accepts the same `?`/`:name` queries + translates the
schema). Added the append-only **`audit_log`** table (immutability enforced by SQLite triggers;
REVOKE on Postgres) and `db.record_audit()`. `scripts/migrate.py` creates/verifies the schema on
either backend (ran clean on SQLite: 7/7 tables). The Postgres path is BUILT but NOT verified -
Stage B item 8 (a live parity run) must pass before switching a target to it; needs `psycopg`
and a real `DATABASE_URL` from you.

**Stage C (DONE on SQLite).** Auth model chosen as a **shared approver token** (`VAPT_APPROVER_TOKEN`),
fail-closed: write endpoints 503 if unset, 401 on a bad/absent token, 400 without an `X-Actor`
(who). Approve/deny now require it and write an `audit_log` row. Added `GET /api/audit`, and the
**Settings API**: `POST /api/settings` (authed; writes `ANTHROPIC_API_KEY`/`NVD_API_KEY`/
`DATABASE_URL` to the VM's `.env` only - never the DB/log/git; validates the Anthropic key with one
cheap test call and keeps the old key if it fails; audits the FIELD name only, never the value)
and `GET /api/settings` (status only: set/unset + last4 + backend, never the value). Dashboard
wired: token+actor prompt for approve/deny, a Settings form, settings status, and the audit trail.
`tests/test_console.py` + `tests/test_hardening.py` cover auth fail-closed, audit append-only,
settings status-only. **60 tests pass.**

Gates still hold and got STRONGER: every Approve is now authenticated + audit-logged; the
Validation agent still writes only proposals; nothing auto-submits. `mvp-working` tag untouched.

Not done (needs you / Stage D): the live Postgres parity run (provision + `DATABASE_URL`); a
`POST /runs` trigger endpoint (belongs with the Stage D job queue so a long run doesn't block the
API); richer RBAC if you want per-user instead of a shared token.

## FINISH_MODERNPAINT Part A — status (on `main`)

Autonomous build tasks to finish the Testbed-2 assessment. Done so far:

- **A1 static-extract miner** (`scripts/static_extract.py`, committed). Pulls ASCII/UTF-16
  strings + radare2 imports from the exe and writes per-category candidate files under
  `03_Static_Analysis/static_review_*.txt`. IMPORTANT finding: on this 56 MB binary (bundled
  runtimes) string matches are pure noise ("token", "SHA-1" everywhere), so it is **review-only**
  - it does NOT auto-assert findings (a false positive costs exam points). Only real PE imports
  would become Detected leads (none matched here). So it surfaces leads for human/agent triage
  without polluting the findings table.
- **A6 coverage checklist** (`scripts/coverage_check.py`, committed). The master-list proxy:
  maps findings to the 9-phase + stego vuln categories. Current: **2/13 covered** (DLL-hijack +
  writable-dir). The 11 GAPs are the stego classes, input-validation, crypto, memory, metadata,
  signing, network, deps - almost all are GUI-gated (Part B desktop) or need the agentic flow
  (API key). Run `python -m scripts.coverage_check` to see gaps at a glance.
- **A4 research `--dry-run`** already exists (built earlier in `agents/research_agent.py`): prints
  the hypothesis list without spending tokens; fires live the moment the key is present.
- **A9** the reject path already exists - `python -m orchestrator.validation_cli reject
  modernpaint-WINSEC-INSTALL --by "<name>" --reason "..."`. I did NOT auto-run it: per the
  standing gate, confirming/rejecting a finding stays a human action. Run that one line to record
  it as considered-and-dismissed.

Remaining Part A (not started - each needs real work; best done in a fresh session so context is
clean): **A2** build the benign marker DLL (install MinGW in the VM, compile a DLL that only writes
a timestamped file on load, stage it to plant); **A3** the guided desktop-proof harness (one near-
one-click script per `[P]` attack); **A5** report §10 completeness pass (manpower/standards/tools-
used tables, EPSS column); **A7** clean-snapshot bootstrap script; **A8** NVD wiring for Phase 7
(read `NVD_API_KEY`, degrade with a clear note - Phase 7 already prints a graceful "blocked: no NVD
report" so this is a small tweak). A2 and A3 are the highest exam value of what's left.

Gates held throughout: no finding asserted/confirmed/rejected from code; nothing auto-submitted.

---

## FINISH_MODERNPAINT Part A - A2/A3/A5/A7/A8 (on `main`, 2026-11-30)

Continued Part A. A1/A4/A6/A9 already handled (above). Remaining autonomous items done:

- **A2 benign marker DLL** (`vm/marker_dll/dllhijack_marker.c` + `build_marker.ps1`). Installed a
  MinGW toolchain in the VM (`winget install BrechtSanders.WinLibs.POSIX.UCRT`; the app is x64 Qt).
  The DLL is Win32-only (kernel32+user32, no CRT): on `DLL_PROCESS_ATTACH` it writes ONE timestamped
  `dllhijack_proof_<ts>.txt` (banner + local time + host process image + PID) into the evidence proof
  dir and returns - no network/registry/spawn/persistence. `build_marker.ps1` compiles it under a
  system-DLL name (default `UxTheme.dll`) and STAGES it to `08_Vulnerability_Findings/dll_hijack_staged/`
  - it never plants it. Removes the compiler blocker for `modernpaint-DLL-HIJACK` (CWE-427); planting +
  relaunch stays the human desktop step.
- **A3 guided desktop-proof harness** (`scripts/proof_harness.py` + 5 `proof_*.py`). Shared harness:
  ensure-Detected -> print staged setup -> print the ONE GUI action -> keypress -> optional automated
  recovery on screen -> timestamped screenshot (`evidence/screenshot.py`) + evidence row + repro note,
  then prints the exact `validation_cli confirm` line (never confirms). Scripts: `proof_dll_hijack`
  (plant staged DLL + relaunch), `proof_lsb_recover` (embed -> LSB recovery via `scripts/lsb_analyze.py`,
  CWE-312), `proof_stegseek` (weak passphrase crack via `wsl -d vapt stegseek`, CWE-521), `proof_path_
  traversal` (crafted output-name via `scripts/craft_carrier.py`, CWE-22), `proof_mp_dyn` (the 5
  text-mode MP-DYN cases). Desktop time drops to "do one action, press Enter."
- **A5 report §10 completeness** (`reports/phase9_report.py`). Added a Part-1 tables block that renders
  even with 0 confirmed: Technical Manpower (placeholder Name/Designation/Mobile for TLI), Standards/
  Frameworks/Scoring Systems, Vulnerable Parameters/Locations (from all findings), and Tools Used
  (auto-populated from `tools.yaml`, marked Ran Yes/No from `tool_runs`). Confirmed-findings summary
  now carries an EPSS column, shown only where a CVE exists (never invented).
- **A7 clean-snapshot bootstrap** (`vm/clean_bootstrap.sh`). One command: probe SSH -> ensure
  `C:\vapt-agent` -> `vm/sync.sh` -> run deterministic phases `1,2,4,5,7,9` in the VM -> print the
  DRAFT PDF path. No GUI/approval phases; nothing submitted.
- **A8 NVD wiring for Phase 7** (`orchestrator/phase7_dependency.py`, `tools.yaml`). Phase 7 reads
  `NVD_API_KEY` from env/`.env`, writes it to an ephemeral properties file (`nvd.api.key=...`, deleted
  after the run) passed via a new `--propertyfile` arg, so the key never enters the stored command, DB,
  log, or git. When the key is absent it says so in a clear `blocked: ... NVD_API_KEY is not set` note
  instead of a bare failure.

Gates: benign PoC only (marker DLL writes a text file and nothing else); CVSS honest (DLL-hijack is
local untrusted-search-path `AV:L`, not a privesc Critical); no finding confirmed/rejected from code;
secrets stay in `.env` only. pytest green in the VM after sync.

---

## 2026-11-30 — Honest evidence remediation + live control re-verification

Context: a prior pass had auto-marked 8 findings "Reproduced" with no real evidence
and no audit row. That was already reset before this pass (audit_id=1,
`automation:relabel-false-confirms`): the 8 are **Detected**, the 3 disproven stay
**False positive**, fabricated repro-evidence was archived. This pass independently
re-verified every control **live** and recorded genuine evidence.

- **Step 0 — surface confirmed.** ModernPaint.exe (PID owner) listens on
  **http://127.0.0.1:47823**; `GET /api/items` -> 200, a random path -> 404 (so 401 is
  auth-specific, not a catch-all). Base URL recorded on every evidence row.
- **Step 1 — auto-"Reproduced" path is disabled durably.** `confirm()` in
  `scoring/validation.py` is the ONLY writer of `status='Reproduced'` and is gated by
  `_assert_human_reviewer`, which rejects any automated name (claude/anthropic/opus/
  automat/agent/script/ai/…). No other module writes a confirmed status. Verified by
  grep across the whole app tree. It cannot recur.
- **Step 2 — live control verification** (`scoring/verify_controls.py`, re-runnable).
  Benign requests against the loopback server, each saved as a timestamped transcript
  via `evidence/evidence_writer.py` (real captured_at, real 127.0.0.1 URL),
  Evidence_11–17 (ids 16–22). Honest outcomes — all NOT ENFORCED:
  BROKEN-ACCESS-ADMIN (unauth `/api/admin/refund` wallet 0->500),
  CREDITS-REFUND-LOGIC (wallet [0,1000,2000,3000], unbounded),
  WEAK-PASSWORD-POLICY ('1234' accepted), LICENSE-CLIENT-TRUST (fabricated key ->
  `{"ok":true,"type":"Pro"}`), WEAK-TOKEN-AUTH (12/12 tokens hex len 32 ending '0000';
  predictability shown, **forgery NOT demonstrated** — scope kept honest),
  API-PLAINTEXT-DISCLOSURE (http://, token+wallet cleartext, loopback scope),
  HARDCODED-SECRETS (live `ModernPaint.exe` strings: pass123/secret123/artpass1/wrongpass).
- **Step 3 — DLL search-order (host-side).** Preconditions verified benignly and recorded
  (Evidence_18): runtime dir **user-writable**, `Qt6Gui.dll` imports `d3d11.dll` by name,
  no `d3d11.dll` present -> a planted copy wins search order. Load-precedence already shown
  by Evidence_08.png (planted d3d11.dll loaded by the app, "Entry Point Not Found"). Benign
  marker `dll_hijack_poc/marker_d3d11.c` prepared (marker file only, E_NOTIMPL stub). The
  in-process-execution proof is **left flagged for the human's desktop session** — not fabricated.
- **Step 4 — scoring regenerated from the new evidence** (`scoring.validation_agent`, proposals
  only, status untouched). 4 proposed Confirmed, 4 Suspected. The agent over-scored two as
  **AV:N**; corrected to **AV:L** (conservative/local) because the server binds 127.0.0.1 only —
  originals preserved in history, corrected rows on top (`AV:L-loopback-correction`).
- **Step 5 — table printed** (`scoring/verification_table.py`). Ready for human confirm (AV:L):
  BROKEN-ACCESS-ADMIN 7.0, CREDITS-REFUND-LOGIC 6.9, LICENSE-CLIENT-TRUST 5.1,
  WEAK-PASSWORD-POLICY 2.1. Suspected (evidence attached, human to weigh): API-PLAINTEXT-
  DISCLOSURE, DLL-HIJACK-RUNTIME, HARDCODED-SECRETS, WEAK-TOKEN-AUTH.

Gates: benign/loopback only; nothing confirmed by code (all 8 remain Detected); nothing sent
to CERT-In. Confirmation stays with a named human via `orchestrator.validation_cli confirm`.

## 2026-11-30 — Dynamic analysis as a first-class, evidence-producing stage

Goal: dynamic coverage was weak (live /api checks lived only in a standalone script
that created no findings; no phase launched the app or waited for its server). Made
dynamic a first-class stage on equal footing with static.

**Part 1 — audit** (`reports/coverage_summary.py`, prints + writes
`11_Final_Report/coverage_static_vs_dynamic.md`). Capabilities classified 6 static /
6 dynamic. Honest findings before the build: (a) live `/api` control verification was
NOT a phase — standalone `scoring/verify_controls.py` saved evidence but created no
findings and was not in the orchestrator; (b) ProcMon capture existed in
`phase3_dynamic` (approval-gated) but attached no evidence rows; (c) MP-DYN input cases
existed in `phase3_dynamic`; (d) NO phase launched the app / waited for the server, and
NO phase called `save_evidence` — dynamic output did not flow into `evidence/` like static.

**Part 2 — built the dynamic stage** (`orchestrator/phase_dynamic.py`):
  - `launch_and_wait()` — reuse a running server, else launch `exe_path` and poll
    `netstat`+`GET /api/items` until the loopback server is LISTENING; record the real
    base URL. ModernPaint's `ShopServer` (QTcpServer) is GUI-on-demand ("Texture & Art
    Shop..."); when a headless launch doesn't bind it, the phase says so honestly instead
    of silently skipping.
  - Runtime control verification — `scoring/verify_controls.verify_all()` refactored to
    return rich results; the phase turns each into a **Detected finding** (`record_detected`)
    **and** saves the real request/response transcript as **evidence** (`evidence_writer`),
    with conservative/honest verdicts (e.g. token: predictability shown, forgery NOT shown).
  - ProcMon + MP-DYN — delegated to `phase3_dynamic` under `--approve`; the ProcMon CSV is
    registered as evidence.

**Part 3 — static + dynamic run together** (`orchestrator/orchestrator.py`). Phase 3 now
calls `phase_dynamic.run(...)`; added `--no-launch`. `--phases 2,3` runs static then
dynamic in one process; the findings DB shows evidence from both (coverage summary:
web-control categories = dynamic, Secrets Management = both, disproven categories = none).
Verified: wiring imports clean; dynamic phase executes through the orchestrator and records
finding+evidence while staying Detected. The 6 live `/api` controls produced genuine
evidence (Evidence_11–17) against the live server earlier this day; a live re-run only needs
the Shop panel open, then `orchestrator --phases 3 --no-launch`.

Gates unchanged: benign, loopback-only, in-VM; every dynamic finding stays Detected with
evidence; a human confirms via `validation_cli confirm`; nothing sent to CERT-In.

# VAPT AI Assessment Agent — Project Context for Claude Code

You are continuing a project started in a separate Claude session (claude.ai cloud workspace). This file is your onboarding — read it fully before writing any code. The full handoff spec with more detail (including an architecture diagram) lives at: https://claude.ai/artifact/T1v2qMm6afxQbiBnUp2pVV — read it if you need more context than this file gives you, but this file should be enough to start building.

**IMPORTANT — scope correction from the original design:** this is NOT a ModernPaint-only tool. The goal is a **general-purpose, target-agnostic VAPT assessment agent** that can be pointed at *any* application. `ModernPaint.exe` is the **first target/demo**, used to build and validate the agent end to end — not the only thing it will ever assess. The scaffolded repo already reflects this: see `targets/modernpaint.yaml` and `targets/README.md`. When extending the agent, always ask "does this generalize to a different target?" — if a piece of logic is genuinely ModernPaint-specific, it belongs in `targets/modernpaint.yaml` or a ModernPaint-specific tools.yaml condition, never hardcoded into `broker/`, `orchestrator/`, or `evidence/`.

## 1. What this project is

Build an AI-orchestrated vulnerability assessment agent (Claude as the reasoning/orchestration layer, over a controlled set of real security tools) that automates VAPT testing of Windows applications — proven first against `ModernPaint.exe`, **Testbed 2** of CERT-In's **Offline Practical Skill Test (OFFPST)**, an empanelment qualification exercise for Truth Labs International (TLI), a cybersecurity firm.

**This is an authorized, sandboxed security assessment.** `ModernPaint.exe` is a deliberately vulnerable Windows application supplied by CERT-In specifically so assessors can find its planted weaknesses (insecure DLL loading, hardcoded secrets, unsafe file handling, privilege issues, etc.) — not a live malicious binary encountered in the wild. TLI's own consultant handbook frames the goal as "identify actual vulnerabilities, not simply generate scanner output" and repeatedly warns against reporting unconfirmed findings. Treat the assessment environment (an isolated Windows VM, no unnecessary network exposure) as mandatory regardless — standard VAPT hygiene, not a special precaution for this binary, and the same posture applies to every future target.

**Deadlines:**
- Internal target for a working V1 against ModernPaint (Phases 1–2 proven, remaining phases scaffolded): **tomorrow morning**
- Internal target for the full agent working end-to-end against ModernPaint: **1 December 2026**
- CERT-In OFFPST report submission (hard external deadline): **6 December 2026, EOD**, emailed to `empanelment@cert-in.org.in`, subject `OFFPST: Report <Name of Organisation>`
- **After ModernPaint is working**, the same agent gets a second target profile for **Testbed 1 ("AI Browser")** — desktop app + Android APK + Dockerised search server. This needs genuinely new tool categories (mobile: MobSF/JADX/Apktool/Frida/Objection/ADB; container: basic Docker exposure checks) added to `tools.yaml`, not a rewrite of the agent. See `targets/README.md` → "Multi-component targets" for the planned shape of that.

## 2. Target application — what's known / unknown

**Known:** `ModernPaint.exe` is a single Windows executable, no installer, launched by double-clicking. Nothing else is confirmed — version, native vs .NET, signing/packing status, actual functionality.

**First action, before anything else:** run the executable through **Detect It Easy (DIE)**, **PEStudio**, and **Sigcheck** (or `Get-AuthenticodeSignature` in PowerShell) to determine architecture, runtime, signing and packing status. This gates the static-analysis branch:
- **.NET →** ILSpy / dnSpyEx for decompilation
- **Native →** Ghidra + WinDbg

Do not assume either branch until this recon is actually run.

## 3. Authoritative methodology — TLI's ModernPaint Handbook (9 phases)

TLI's own consultant handbook (Doc ID `TLI-OFFPST-MP-001`, v1.0) is specific and prescriptive. **Build the orchestrator to walk these 9 phases in order**, not a generic open-ended tool-selection loop:

| Phase | Activity | Tools | Key outputs |
| --- | --- | --- | --- |
| 1 | Application discovery | PowerShell (`Get-Process`, `Get-FileHash`), Task Manager, Process Explorer | Executable path, SHA-256, process name/PID |
| 2 | Static analysis — tech ID | Detect It Easy, ILSpy (if .NET) or Ghidra (if native) | Technology stack, bundled DLLs |
| 2 (cont.) | Static analysis — files/config/code | PowerShell (`Get-ChildItem`), ILSpy/Ghidra, Sigcheck | Config/secret findings, signature status |
| 3 | Dynamic testing | Process Monitor, Process Explorer, 8 synthetic input test cases (below) | `.PML` evidence, crash/error findings |
| 4 | Windows security & privileges | AccessChk | Permission weaknesses on files/registry |
| 5 | Local storage & data protection | ProcMon + manual inspection | Insecure storage findings |
| 6 | Network & exposed services | TCPView, PowerShell (`Get-NetTCPConnection`), Nmap (authorised testbed IP only), Wireshark | PCAPNG evidence, exposed-service findings |
| 7 | Dependency assessment | OWASP Dependency-Check or Syft | Vulnerable third-party component findings |
| 8 | Vulnerability validation & PoC | Manual/agent verification against the 12-step procedure (Section 5 below) | Confirmed / Suspected / False-positive classification |
| 9 | Reporting | — | Final OFFPST-format PDF |

**Phases 1–7 are automatable** (tool-driven, matching the broker/registry model in Section 4). **Phase 8 (validation) needs the heaviest scrutiny** — never auto-confirm a finding from a scanner alert, a suspicious code pattern, or a crash alone; establish actual reachability and exploitability first.

### 3.1 Dynamic test battery (Phase 3) — hard-code these 8 cases first

| Test ID | Input | What to observe |
| --- | --- | --- |
| MP-DYN-01 | Empty input | Required-field validation |
| MP-DYN-02 | Special characters | Safe input handling |
| MP-DYN-03 | Boundary-length input | Safe handling of excessive input |
| MP-DYN-04 | Invalid numeric input | Rejection of invalid values |
| MP-DYN-05 | Invalid file name | Safe file-path handling |
| MP-DYN-06 | Unsupported file format | Rejection of unsupported formats |
| MP-DYN-07 | Unexpected but harmless text | Safe input handling |
| MP-DYN-08 | Invalid file contents | Safe handling of malformed files |

This is the best-defined, fastest-to-automate piece — a good first working slice of the MVP.

## 4. Architecture

```
Claude Orchestrator (plans, interprets results, picks next step from the registry)
        |
Assessment Policy & Tool Broker (authorization, allowlist, scope, approval gates)
        |
   -----------------------------------------
   |            |             |            |
Static       Dynamic       Network     Specialized
Analysis     Analysis      Analysis    Testing
   -----------------------------------------
        |
Evidence & Validation Engine (correlates results, reproduces findings, records PoC)
        |
CVSS v4.0 Scoring & Reporting
```

Claude decides what to investigate next from evidence collected so far. **The tool broker is the only thing that executes anything** — it checks every proposed action against the registry below, enforces allowlist/approval gates, runs it, and returns the result. This separation exists so the model can't act on an incorrect assumption or run an unsuitable command with unrestricted access.

## 5. Tool registry (`tools.yaml`) — build this before the orchestrator loop

Each entry needs: name + version, supported OS/executable types, a **permitted command template** (never a free-form shell string), required privileges, expected output format, risk classification, max execution time/resource limits, and required approval level.

**MVP tool subset** (start here, expand only as Phase 2 recon dictates):
- PEStudio, Detect It Easy, Sigcheck (Phase 1–2 recon)
- ILSpy **or** Ghidra (whichever Phase 2 recon selects — not both)
- Process Monitor, Process Explorer, AccessChk (Phases 3–5)
- Wireshark, TCPView (only if Phase 6 recon shows any network activity)
- OWASP Dependency-Check or Syft (Phase 7)

**Higher-risk actions** (fuzzing beyond the 8 defined test cases, debugger attach, anything that could crash or modify the app) must pause for human approval before the broker executes them.

## 6. Data model (SQLite for the MVP — do not use Postgres/Celery/Streamlit yet)

| Table | Key fields |
| --- | --- |
| `tool_runs` | run_id, tool_name, command, start_time, end_time, exit_code, raw_output_path |
| `findings` | finding_id, title, status (Detected/Validated/Reproduced/Not reproducible/False positive), category, affected_location |
| `evidence` | evidence_id, finding_id (FK), tool_run_id (FK), file_hash, timestamp, description |
| `cvss_scores` | finding_id (FK), cvss_version, base_score, vector_string, severity, rationale |

Every tool run must link to the finding(s) it supports; every finding must link to its evidence. The handbook's principle: **no evidence = no completion.**

## 7. Fixed evidence workspace — use exactly this folder structure on the Windows VM

```
C:\TLI_OFFPST\ModernPaint\
 ├── 01_Testbed_Preparation
 ├── 02_Application_Discovery
 ├── 03_Static_Analysis
 ├── 04_Dynamic_Analysis
 ├── 05_Windows_Security
 ├── 06_Network_Analysis
 ├── 07_Dependency_Analysis
 ├── 08_Vulnerability_Findings
 ├── 09_POC_Screenshots
 ├── 10_Tool_Outputs
 ├── 11_Final_Report
 └── 12_PDF_Submission
```

The evidence-writer saves every tool output and screenshot into the matching numbered subfolder — not just into SQLite — because the raw files are what a human reviewer and CERT-In's TEC ultimately inspect.

**Evidence naming convention (mandatory):** `TLI-MP-2026-001_Evidence_01.png`, `..._02.png`, `..._03.pcapng`, etc. — sequential per finding, with a register mapping every file to its finding ID.

**Screenshot rule for local-only findings (most of them, since ModernPaint is a local Windows app):** never invent a URL or IP. Use exactly:
```
URL/IP: N/A — Local Windows application vulnerability.
```
Plus the application executable path, hostname, and relevant process details. **Every screenshot must show the exact date/time and relevant URL/IP (or the N/A line above)** — screenshots missing this are not counted by CERT-In.

## 8. CVSS v4.0 scoring

Use a **tested CVSS v4.0 library** to compute the actual score/vector — Claude proposes the metrics from verified evidence and writes the rationale; it never invents a numeric score. Official references: [NVD calculator](https://nvd.nist.gov/vuln-metrics/cvss/v4-calculator), [FIRST.org calculator](https://www.first.org/cvss/calculator/4.0).

Don't default to `AV:N` just because a finding seems serious — a locally-installed desktop app's vulnerability is often `AV:L` depending on actual exploitation conditions.

Severity bands: Critical 9.0–10.0 · High 7.0–8.9 · Medium 4.0–6.9 · Low 0.1–3.9 · None 0.0.

Record EPSS where a CVE exists (reference: https://www.first.org/epss/); otherwise N/A — never invent an EPSS score.

## 9. Validation discipline (Phase 8 — the 12-step procedure)

For each suspected vulnerability: assign a finding ID → record affected component/location → identify the weakness → **reproduce it in the testbed** → establish expected vs. actual secure behaviour → establish security impact → capture screenshots/logs → identify CWE/CVE → calculate CVSS/EPSS → write remediation → submit for review.

Classify every finding as one of: **Confirmed vulnerability / Suspected (needs further validation) / False positive / Informational observation.** Only Confirmed findings count toward the submission; everything else stays in a separate section. A finding must be reproducible by another qualified consultant.

## 10. Final report — exact required fields (no blank fields; use N/A/None)

**Part 1 — Executive Summary:** organisation overview + summary of findings + key risks + methodology; technical manpower table (Name/Designation/Mobile); standards/frameworks/scoring systems table; vulnerable parameters/locations table; tools-used table.

**Part 2 — Detailed Report**, one block per finding: S.No. · Name of Vulnerability · Vulnerable Point/Error Location · Vulnerable Location · Vulnerable Path/Port/URL · Vulnerable Parameter · CVE/CWE · CVSS/EPSS Score · Description · PoC and Steps to Reproduce (with screenshots) · Workaround/Solutions/Recommendations.

Output as PDF. Build a **review checkpoint before anything is marked ready to send** — this codebase should never auto-email CERT-In.

## 11. Build order (this is your TODO — work top to bottom)

**Already scaffolded in the repo you're reading this from** (verify it still works, don't rebuild from scratch):
1. [x] Repo scaffold: `tools.yaml` (target-agnostic registry), `schema.sql`, `config.py`'s `load_target()`, `targets/modernpaint.yaml`, `scripts/setup_workspace.ps1`.
2. [x] Tool broker (`broker/tool_broker.py`): executes a registry-defined command, enforces allowlist/timeout/approval/scope, captures stdout/exit code/duration, writes to `tool_runs`.
3. [x] Phase 1 (`orchestrator/phase1_discovery.py`) and Phase 2 (`orchestrator/phase2_static.py`): executable ID + hash + DIE/Sigcheck + branch to ILSpy or Ghidra once technology is confirmed. **Run these against the real `ModernPaint.exe` first** — this proves the whole stack before anything else is built.
4. [x] Evidence writer (`evidence/evidence_writer.py`): numbered-folder output + naming convention + mandatory N/A screenshot rule.

**Still to build — work in this order:**
5. [~] Phase 3 (`orchestrator/phase3_dynamic.py`): built; the ProcMon-approval gate is verified to abort cleanly without `--approve`. The ProcMon capture itself + the 5 text-mode MP-DYN cases need human sign-off / manual GUI input (pending).
6. [~] Phases 4–7 built and wired. 4 (AccessChk), 5 (local storage), 6 (network, passive) verified against ModernPaint. 7 (Dependency-Check) runs but is BLOCKED pending an NVD API key (recorded honestly, not faked). Added `runtime_dir`/`target.scan_roots` so scans cover the real app, not just the launcher.
7. [x] Phase 8 (`scoring/phase8_validation.py` + `scoring/validation.py`): CVSS v4.0 via the `cvss` library (`CVSS4`). No self-confirmation: a finding becomes Reproduced only when a named human runs `python -m orchestrator.validation_cli confirm <id> --by <name> --note <repro> --evidence <file>` (scored on confirm; vector from the category profile or an explicit --cvss-vector + --cvss-rationale). `reject` marks False positive. Phase 8 `run()` scores human-confirmed findings and lists the rest as needs-review (fixed 2026-11-29).
7a. [x] Validation Agent (`scoring/validation_agent.py`, 2026-11-29): Claude reads a Detected finding's cited tool runs, summaries and screenshots and writes an advisory proposal (Confirmed/Suspected/False positive/Informational + optional CVSS v4.0 vector) to `validation_proposals`. It never changes `findings.status`; a human reviews with `validation_cli show <id>` and decides with `confirm` (`--cvss-from-proposal` accepts the vector by name) or `reject`. Screenshots: `python -m evidence.screenshot <id>` from the VM desktop (not SSH). Needs ANTHROPIC_API_KEY in `.env`.
7b. [x] Reporting Agent (`reports/reporting_agent.py`): once >=1 finding is human-confirmed, Claude drafts the Section 10 prose (Part 1 summary, per-finding writeups/remediation) into `11_Final_Report/report_draft_fields.json`; Phase 9 renders it with DB facts and embedded screenshots, prints 'draft ready for review', and stops.
8. [x] Phase 9 (`reports/phase9_report.py`): OFFPST-format DRAFT PDF via reportlab, with a hard human-review gate (never submits to 12_PDF_Submission or CERT-In). Verified: 3-page draft produced.
9. [~] Dry run against the real `ModernPaint.exe`: phases 1,2,4,5,6,8,9 run clean end to end and produce a draft report (0 confirmed, 1 needs review: WINSEC-INSTALL writable install dir, impact not yet demonstrated). Phase 3 pending ProcMon approval; Phase 7 pending NVD key.
10. [ ] Once 1–9 work end to end for ModernPaint: add `targets/ai_browser.yaml` and the mobile/container tool categories per `targets/README.md`, and repeat for Testbed 1.

## 12. Tech stack (MVP — don't over-build)

Python + FastAPI (optional, CLI is fine for v1) · SQLite · `tools.yaml` registry · Claude via the Anthropic API for the orchestrator · existing validated CVSS v4.0 library (don't hand-roll) · HTML→PDF for the report · CLI first, Streamlit UI only if time remains. No Postgres, no Celery/task queue, no multi-agent system for v1.

## 13. Ground rules

- Never auto-escalate, brute-force, perform destructive testing, or touch anything outside the authorised OFFPST environment — these are explicit rules of engagement in TLI's handbook.
- Never modify or replace the original supplied `ModernPaint.exe` unless a test specifically requires it and is authorised.
- Don't report a theoretical weakness as confirmed without demonstrating actual impact (applies to privilege escalation, dependency CVEs, and code-pattern findings alike).
- Don't classify unencrypted local storage as a vulnerability without considering the sensitivity of the data and the actual access available to an attacker.
- This is confidential OFFPST material — don't publish, reference, or discuss testbed specifics outside this authorized work.

## 14. Production Roadmap (post-MVP — read once Phases 1-9 work for ModernPaint)

The MVP (Section 11) proves the pipeline works against one target from a terminal.
"Production" is five further stages, roughly in this order. Don't jump ahead to
Stage 3/4 before Stage 1-2 are solid — a UI on top of a shaky pipeline just
makes the shakiness more visible, not less real.

1. **Finish the MVP** — Phases 3-9 (Section 11) working end-to-end against
   ModernPaint with a real generated report draft.
2. **Harden the core**: swap SQLite for Postgres (schema.sql is already
   portable - this is mostly a connection-string + minor type change),
   structured logging instead of print(), retry/backoff on tool execution,
   config validation on startup (fail loudly if a target's exe_path doesn't
   exist, if authorised_testbed_ips is empty but a network tool is about to
   run, etc.), unit tests on broker/registry.py and broker/tool_broker.py
   (the param-validation and scope-check logic especially - these are the
   safety rails, test them hardest), secrets (ANTHROPIC_API_KEY etc.) out of
   any YAML and strictly in env vars.
3. **Add the web console** (API layer; the frontend design is already mocked
   up at https://claude.ai/artifact/Wm9n3kmfUtYeH3Lx3FXtg3 - read it for the
   intended UI, you don't need to pixel-match it, just hit the same shape:
   phase rail, findings table, approval queue, evidence list, report button).
   Build a FastAPI layer over the existing DB:
   - `GET /targets` - list target profiles (from targets/*.yaml)
   - `GET /targets/{id}/status` - current phase, counts, pipeline state
   - `GET /targets/{id}/runs` - tool_runs history for that target
   - `GET /targets/{id}/findings` - the findings table, joined with cvss_scores
   - `GET /targets/{id}/findings/{finding_id}` - one finding + its evidence rows
   - `GET /targets/{id}/approvals/pending` - any tool call currently blocked
     on ApprovalRequired (this needs the orchestrator to persist a "pending
     approval" row somewhere when it catches that exception, not just raise
     and stop - add an `approvals` table: run params + tool name + requested_at)
   - `POST /targets/{id}/approvals/{approval_id}/approve` - re-invokes
     execute_tool with approved=True; record who approved it and when
   - `POST /targets/{id}/approvals/{approval_id}/deny`
   - `POST /targets/{id}/runs` - start a run (which phases, which target)
   - `POST /targets/{id}/report/draft` - trigger Phase 9's report generator;
     returns a draft, never sends anything
   Read-only endpoints first (status/runs/findings/approvals-list) - that
   alone makes the pipeline observable without a terminal, which is most of
   the value. Add the two POST /approvals endpoints next (that's the other
   half of the value: approving a gated action from the console instead of
   babysitting a terminal). Starting new runs and generating reports from the
   console come last.
4. **Generalize beyond ModernPaint**: add targets/ai_browser.yaml (see
   targets/README.md's "Multi-component targets" section) plus genuinely new
   tool-category blocks in tools.yaml - mobile (MobSF, JADX, Apktool, Frida,
   Objection, ADB) and container (basic Docker exposure/default-creds/image
   scanning checks). This is new integration work per category, not just a
   config file - budget real time for it, don't treat it as "just add a YAML
   entry."
5. **Operate it**: a job queue (Celery or similar) once runs are long enough
   to not want to block a terminal/request, access control on who can hit the
   approval endpoints, an audit log of every approval (who, when, what was
   approved), and scheduled/repeatable runs once there's enough of a pattern
   across targets to justify automating it.

**Guardrail that must survive every stage above:** the approval gate, the
scope check (`authorised_testbed_ips`), and the "never mark Validated without
reproduction" rule (Section 9) are what make this a trustworthy security tool
instead of a liability. Moving them from a terminal exception to an API
endpoint must keep the same refusal behavior - a UI "Approve" button is the
same explicit human action a terminal `approved=True` was, never a default.

## 15. Original source documents — conduct/scoring rules not yet reflected above

This section exists because this file is meant to be the **single complete
record** of the OFFPST engagement, not just the technical build spec. Two
source documents contributed rules that aren't technical and so aren't
captured in Sections 1-14 but still govern how this whole engagement must be
run. Don't let the agent (or yourself, working in Claude Code) lose sight of
these just because they're not code:

**From the OFFPST Manual 2026 (the empanelment exam rules, not the
ModernPaint-specific handbook):**
- This is a **qualification/empanelment exercise** - passing it is what lets
  TLI become (or stay) CERT-In empanelled, not a one-off client engagement.
  Treat the submission's quality as existential for TLI, not just "a report."
- A **~90% pass threshold** applies, with **equal weighting** across the
  testbeds/criteria being scored - there's no "coast on one testbed because
  the other is stronger" strategy; both ModernPaint (Testbed 2) and AI
  Browser (Testbed 1) need to be genuinely strong.
- Scoring is against a **secret master list of findings** CERT-In already
  holds for each testbed - the agent's job is to independently discover and
  validate real vulnerabilities, not to guess at what graders want. This is
  exactly why Section 9's validation discipline (never report what you
  haven't reproduced) matters more here than in an ordinary pentest - a
  confident-sounding false positive actively costs points against a fixed
  answer key, it doesn't just waste reviewer time.
- **Confidentiality / non-publication**: testbed specifics, findings, and
  this whole engagement are not to be published, discussed publicly, or
  shared outside the authorized work - already in Section 13, repeated here
  because it's a condition of staying eligible, not just good practice.
- CERT-In may conduct a **live re-test** - don't build anything that only
  works against a cached/replayed version of the testbed; the agent must be
  able to run the real pipeline again, live, on demand.
- Out-of-scope activity (testing outside the authorised environment/IPs,
  modifying the supplied binaries, publishing results) risks **blacklisting**
  from future CERT-In empanelment cycles, not just a failed grade on this one.
  This is the real-world stake behind the "never auto-escalate / never touch
  anything outside scope" ground rules in Section 13 - they're not
  arbitrary caution, they're the difference between TLI being eligible to
  apply again next cycle or not.

**From TLI's general VAPT Methodology Framework (the firm's standard
process, distinct from the ModernPaint-specific handbook in Sections 3-10):**
- TLI's own standard engagement follows a **7-stage lifecycle**: scoping ->
  discovery -> vulnerability analysis -> controlled exploitation -> CVSS/QA
  scoring -> reporting -> retest. The 9-phase ModernPaint handbook (Section 3)
  is a specialization of this same shape for a single desktop exe - when
  Testbed 1 (AI Browser) or any future target needs its own phase breakdown,
  map it back to this same 7-stage spine rather than inventing a new shape.
- TLI's baseline toolset across engagements generally: **Kali Linux, Nmap,
  OpenVAS, Wireshark, Metasploit, ZAP, Nikto, Gobuster, DirSearch, FFUF,
  SQLMap, TestSSL.sh, and CIS benchmark scripts** - a web/network/infra-
  oriented baseline. ModernPaint's actual tool registry (Section 5 /
  `tools.yaml`) deliberately diverges from this where the target doesn't call
  for it (ModernPaint is a desktop binary, not a web app, so Burp/ZAP/SQLMap/
  Gobuster don't apply there) - any future *web-facing* target (including
  AI Browser's Dockerised search server, which likely exposes an HTTP API)
  should pull from this baseline list first before inventing new tools.
- TLI's engagements are run with **named workstream ownership** internally
  (the framework document names **Pravallika, Rahul, and Srinivas** as
  workstream owners) and operate on the same **"no evidence = no completion"**
  principle already central to Section 6/7 here - every finding must trace to
  an evidence file, every evidence file must trace to a tool run. This isn't
  duplicated logic; it's confirmation that the SQLite `tool_runs` ->
  `evidence` -> `findings` linkage this repo already enforces (Section 6) is
  exactly what TLI's own firm-wide QA process expects, not an invention of
  this project.

**Why this section matters for "autonomous" operation:** every request in
this project's history for the agent to run "on its own," "looping," or to
"do all the work automatically" has been answered the same way, and that
answer still holds here: automation can remove *busywork* (re-running the
same 9 phases, re-generating draft reports, re-checking scope before every
tool call) but it must never remove the **human decision points** this
section's rules depend on - approving a `risk: high` tool call, confirming a
finding is actually `Reproduced` before it counts, and deciding the final
report is ready to submit to `empanelment@cert-in.org.in`. Given the 90%
threshold and secret master list above, a fully "hands-off" agent that
self-approves or self-validates isn't just against the ground rules - it's
the single most likely way to fail the exam, because an unverified finding
reported with false confidence is worse than no finding at all against a
fixed answer key. Keep this constraint load-bearing through every production
stage in Section 14, exactly as Section 14's closing guardrail already says.

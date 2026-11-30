# ModernPaint Assessment + Agent — Progress & Production Status

_Scope: the VAPT agent and the ModernPaint (CERT-In OFFPST Testbed 2) assessment, plus
the production-readiness work. Testbed 1 (AI Browser) is intentionally out of scope here._

Last updated: 2026-11-30. Branch `main` (hardening merged). Fallback: tag `mvp-working`
+ branch `mvp-working-backup` (the pre-hardening MVP, kept for the 6-Dec submission).

---

## 1. Executive summary

- **The agent is built and hardened.** MVP (all 9 phases + 3 reasoning agents + console)
  is complete; production hardening Stages A-C are merged to `main`. **60 tests pass**,
  full pipeline runs clean end-to-end on SQLite.
- **The ModernPaint assessment has run end-to-end** and produced a draft report with
  **3 Detected findings, 0 Confirmed** (by design: nothing is Confirmed from code).
- **One strong real lead:** a DLL-hijack planting vector (CWE-427) backed by ProcMon evidence.
- **What remains is operating the agent** (add the API key, do the GUI-gated confirmations)
  and two optional production items (live Postgres parity, Stage D job queue).
- **Both safety gates hold:** findings only reach `Pending_Review`/`Detected` from code;
  nothing is auto-submitted to CERT-In.

---

## 2. The agent (tool) — status

### 2.1 MVP (complete)
| Area | Status |
|---|---|
| Tool broker + registry (allowlist, approval + scope gates) | Done |
| `tools.yaml` registry — 35 tools (host/binary, DLL-hijack, memory, stego, fuzz) | Done |
| Phases 1-2 (discovery, static/DIE) | Done |
| Phase 3 (dynamic, 8 MP-DYN cases + ProcMon) | Built; GUI cases need the desktop |
| Phases 4, 4b, 5 (Windows security, DLL-hijack reachability, local storage) | Done |
| Phase 6 (network) | Passive only; active tools refuse without authorised IPs |
| Phase 7 (dependency) | Built; blocked on the NVD data feed/key |
| Phase 8 (validation + CVSS v4.0) | Done (proposes; human confirms) |
| Phase 9 (OFFPST PDF report) | Done (draft only; human review gate) |
| Research / Validation / Reporting sub-agents (Claude) | Done; need `ANTHROPIC_API_KEY` to run |
| Screenshot evidence tool | Done (runs in the VM desktop session) |
| Read-only web console + dashboard | Done |

### 2.2 Production hardening (merged to `main`)
| Stage | Item | Status |
|---|---|---|
| A | Startup config validation (`validate_target`) | Done |
| A | Structured JSON logging + **secret redaction** | Done |
| A | Broker retry on transient spawn + failed-run recording | Done |
| A | Safety-rail unit tests (approval/scope/condition/validation/redaction) | Done |
| A | Secrets strictly in env (`.env` gitignored, `.env.example`, fail-fast) | Done |
| B | Dual SQLite/Postgres DB seam via `DATABASE_URL` (SQLite default) | Done |
| B | Append-only `audit_log` (immutable) + `record_audit()` | Done |
| B | Migration script (`scripts/migrate.py`) | Done on SQLite |
| B | **Live Postgres parity run** | **Not done — needs you** |
| C | Shared-token auth (`VAPT_APPROVER_TOKEN`), fail-closed | Done |
| C | Audit on every approve/deny | Done |
| C | Settings API (key entry, status-only, validate-on-save, field-only audit) | Done |
| C | Dashboard wired (auth prompt, settings form, audit trail) | Done |
| D | Job queue / scheduled runs | Not done — optional |

Gates got STRONGER in hardening: every Approve is authenticated + audit-logged.

---

## 3. ModernPaint assessment — status

### 3.1 Phases executed (deterministic, no API key)
`1,2,4,4b,5,7,9` ran clean end-to-end. Technology confirmed **native PE64 (MinGW/GCC,
GNU ld 2.37), unsigned, 56 MB**. Draft report written to
`11_Final_Report/TLI-MP-2026-001_OFFPST_Report_DRAFT.pdf` (0 confirmed / 3 needs-review).

### 3.2 Findings (3 Detected, 0 Confirmed)
| Finding | CWE | State | Notes |
|---|---|---|---|
| `modernpaint-DLL-HIJACK` | CWE-427 | Detected | **Strong real lead.** ProcMon shows the app loading 26 system DLLs from its user-writable `%LOCALAPPDATA%\ModernPaint\runtime\…` dir (all NAME NOT FOUND) before System32 → plantable. Confirm by planting a benign marker DLL from the desktop. |
| `modernpaint-PROCMON-01` | N/A | Detected | Suspected, from an earlier capture; re-validate. |
| `modernpaint-WINSEC-INSTALL` | CWE-276 | Detected | Relocation artefact (install moved to Program Files, not user-writable). **Should be rejected.** |

### 3.3 Attacks (the 4 `[P]` priorities)
| # | Attack | Harness | Live run |
|---|---|---|---|
| 1 | DLL hijacking (CWE-427) | Done — ProcMon reachability + AccessChk | Load-proof needs a compiler + desktop |
| 2 | Recoverable payload (CWE-311/312) | Done — custom LSB (`lsb_analyze.py`), zsteg | Needs the app to embed a secret (GUI) |
| 3 | Weak passphrase (CWE-521/916) | Done — stegseek installed (WSL1) | Needs a steghide carrier from the app (GUI) |
| 4 | Path traversal on extract (CWE-22) | Done — crafted-carrier generator | Needs the extract flow (GUI) |

---

## 4. Tools in the VM
- **Installed (8 + built-ins):** zsteg, FLOSS, radare2, exiftool, Robber, DLLSpy,
  StegExpose, **stegseek** (WSL1 distro `vapt`) + DIE, AccessChk, Procmon, Ghidra (JDK 25).
- **Deferred (Linux-only, not needed for the `[P]` cases):** binwalk, stegdetect, aletheia.

## 5. VM / infrastructure
- Testbed VM `modernpaint-testbed` is healthy (Hyper-V off, `sshd` auto-start, CPU idle).
- Code syncs to `C:\vapt-agent`; evidence workspace at `C:\TLI_OFFPST\ModernPaint\`.
- Clean-snapshot dry run: **not yet done** (needs SSH/file-copy onto the grading-clean snapshot).

---

## 6. How to operate it

```
# 0. one-time: add the key (per machine), then verify
#    C:\vapt-agent\.env  ->  ANTHROPIC_API_KEY=sk-ant-...
python -m scripts.migrate                       # verify schema (7/7 tables)

# 1. deterministic scan (no key)
python -m orchestrator.orchestrator --target modernpaint --phases 1,2,4,5,7,9

# 2. agentic flow (needs the key)
python -m agents.research_agent
python -m scoring.validation_agent
python -m orchestrator.validation_cli show <finding_id>
python -m orchestrator.validation_cli confirm <finding_id> --by "<name>" --reproduction-note "..."
python -m reports.reporting_agent

# 3. console (read-only + authed approvals/settings)
python -m api.console                           # http://127.0.0.1:8777
#   set VAPT_APPROVER_TOKEN for approve/deny + settings writes
```

---

## 7. What is left (ModernPaint + production only)

### Operating the assessment (you)
1. Add `ANTHROPIC_API_KEY` to the VM `.env`, then run the agentic flow.
2. **Confirm findings from the VM desktop** (GUI-gated) — this is where Detected becomes
   Confirmed: benign marker DLL for the DLL-hijack, the 5 MP-DYN input cases, embed→LSB,
   path-traversal extract. Capture screenshots (the evidence tool).
3. Reject `modernpaint-WINSEC-INSTALL`.
4. Clean-snapshot dry run on the grading-clean VM before 6 Dec.
5. Install binwalk/stegdetect/aletheia if you want full stego coverage (Linux node/WSL2).

### Production (optional, after the exam)
6. Live Postgres parity run (provision + `DATABASE_URL` + `pip install psycopg[binary]` +
   `python -m scripts.migrate` + a full run) before switching any target off SQLite.
7. Stage D: job queue / scheduled runs.
8. Richer RBAC (per-user) instead of the shared approver token, if needed.

### Done — not on the "left" list
MVP (all phases + agents + console), hardening Stages A-C, the DLL-hijack lead, stegseek,
VM recovery/stability, 60 passing tests, and the end-to-end draft report.

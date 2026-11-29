# START_TESTING.md — how to run the agent (ModernPaint, Testbed 2)

Everything here runs **inside the VM** at `C:\vapt-agent` unless noted. The repo on this
host syncs there with `vm/sync.sh`. The VM is `modernpaint-testbed` (SSH on 2222).

## 0. One-time setup (required before the agentic flow)

1. **API key** — the only must-have. In the VM, add to `C:\vapt-agent\.env`:
   ```
   ANTHROPIC_API_KEY=sk-ant-...        # your key; never commit it
   ORCHESTRATOR_MODEL=claude-opus-5-5  # optional override
   ```
   (NVD API key is optional — only speeds up Phase 7 dependency scanning.)
2. Confirm tools: `python -m pytest -q` in `C:\vapt-agent` should show **47 passed**.

## 1. Deterministic scan (no API key needed) — safe to run now

```
python -m orchestrator.orchestrator --target modernpaint --phases 1,2,4,5,7,9
```
Collects recon + static + Windows-security + DLL-hijack reachability + dependency, then
writes a **draft PDF** to `11_Final_Report\`. Produces findings in **Detected** status.

## 2. Agentic flow (needs the API key)

```
python -m agents.research_agent         # ranks hypotheses -> Detected findings
python -m scoring.validation_agent      # Claude triages each -> a proposal (not a verdict)
python -m orchestrator.validation_cli show <finding_id>     # review a proposal
python -m orchestrator.validation_cli confirm <finding_id> --by "<name>" --reproduction-note "..."
python -m reports.reporting_agent       # drafts the report once >=1 finding is confirmed
```
Gate: Claude only **proposes**; a named human runs `confirm`. Nothing is ever sent to CERT-In.

## 3. Real lead already found (attack #1, DLL hijack, CWE-427)

`modernpaint-DLL-HIJACK` (Detected): ModernPaint searches its **user-writable** runtime dir
`%LOCALAPPDATA%\ModernPaint\runtime\...` for 26 system DLLs (all NAME NOT FOUND) before
System32. To confirm from the **VM desktop** (needs an interactive session + a compiler for a
benign marker DLL): drop a benign `UxTheme.dll` there, relaunch, screenshot the load, then
`validation_cli confirm`.

## 4. Read-only console

```
python -m api.console        # http://127.0.0.1:8777
```
Phase rail, findings table + detail, evidence, approval queue, recent runs.

## 5. Needs the interactive VM desktop (not SSH)

- Screenshots: `python -m evidence.screenshot <finding_id> --delay 5 --note "..."`
- The 5 MP-DYN GUI text cases, embed-then-LSB (attack #2), path-traversal extract.
- Approval-gated steps (Phase 3 ProcMon, etc.): approve via `approvals_cli` or the console.

## 6. Pointing the agent at a NEW application

Add `targets/<app>.yaml` (exe path, app_dir, runtime_dir, scope, workspace) and install the
same tool set on that box. No agent code changes — it's target-agnostic.

## 7. Tool status (this VM)

Installed: zsteg, FLOSS, radare2, exiftool, Robber, DLLSpy, StegExpose, DIE, AccessChk,
Procmon, Ghidra (JDK 25), **stegseek** (WSL1 distro `vapt`; call it with `/mnt/c/...` paths,
e.g. `wsl -d vapt stegseek /mnt/c/TLI_OFFPST/.../carrier.jpg /mnt/c/.../wordlist.txt`).
Deferred (Linux-only, not needed for the [P] cases): binwalk, stegdetect, aletheia.

## 8. Not done / for after 6 Dec (production hardening)

Postgres, structured logging, auth/access control, audit log, job queue, full web console,
the clean-snapshot dry run. See CLAUDE.md §14. This is a working MVP, not production-grade yet.

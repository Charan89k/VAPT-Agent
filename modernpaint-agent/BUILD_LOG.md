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

---

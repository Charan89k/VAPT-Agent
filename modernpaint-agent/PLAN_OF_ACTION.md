# Plan of Action — AI VAPT Agent (CERT-In OFFPST 2026)

**Owner org:** Truth Labs International · **Program:** CERT-In empanelment / OFFPST 2026
**Targets:** Testbed 1 = *AI Browser* (Windows .exe + Android .apk + Dockerised Search Server) · Testbed 2 = *ModernPaint.exe*
**Submission deadline:** 06 Dec 2026 · **Qualifying score:** ≥ 90%

This document is the design + execution plan the agent in this repository implements. It fuses three inputs:
1. **OFFPST_MANUAL_2026** — the rules of engagement and the mandatory CERT-In report format (Para VI).
2. **Security AI Agents** — the Claude-orchestrated thick-client assessment architecture (built around ModernPaint).
3. **Truth Labs CERT-In VAPT Standard Methodology** — the 7-stage lifecycle, tool baseline, finding format, evidence rules, RACI.

---

## 1. Objective

Build a **Claude-orchestrated VAPT agent** that autonomously assesses a target across *many parameters* (static, dynamic, filesystem, network, dependency, thick-client business logic), validates findings, scores them with **CVSS v4.0**, captures reproducible evidence, and emits a report in the **exact CERT-In OFFPST format** — while staying inside scope and under policy control.

Design principle (from the Security AI Agents doc): **maximise attack-surface coverage, not vulnerability count.** Claude *decides what to investigate next*; a deterministic **tool broker** *executes* under an allowlist. Discovery, validation, and scoring are separated so a scanner alert or a crash is never auto-promoted to a confirmed vulnerability.

## 2. Architecture (what the code builds)

```
                    ┌──────────────────────────────────────────────┐
                    │  Claude AI Orchestrator (planner.py)          │
                    │  plans tests, picks tools, interprets output  │
                    │  — deterministic fallback when no API key —   │
                    └───────────────┬──────────────────────────────┘
                                    │ proposes actions (JSON, registry-constrained)
                    ┌───────────────▼──────────────────────────────┐
                    │  Policy & Tool Broker (scope.py + broker.py)  │
                    │  authz · allowlist · scope · approval gates · │
                    │  timeouts · no shell=True · evidence capture  │
                    └───────────────┬──────────────────────────────┘
        ┌───────────────┬───────────┼───────────────┬───────────────┐
        ▼               ▼           ▼               ▼               ▼
   Recon (pure    Static        Dynamic        Filesystem      Network /
   Python PE/     analysis      analysis       security        Dependency
   .NET)          (DIE/Ghidra/  (Procmon/      (AccessChk/     (nmap/Syft/
                  ILSpy/FLOSS)  WinDbg/Frida)  icacls/Regshot) Grype/ZAP)
        └───────────────┴───────────┼───────────────┴───────────────┘
                                    ▼
                    ┌──────────────────────────────────────────────┐
                    │  Evidence & Validation Engine (evidence.py)   │
                    │  correlate · de-dup · reproduce · confidence  │
                    │  SHA-256 · timestamped screenshots (URL/IP)   │
                    └───────────────┬──────────────────────────────┘
                                    ▼
                    ┌──────────────────────────────────────────────┐
                    │  CVSS v4.0 Scoring (cvss.py, validated lib)   │
                    └───────────────┬──────────────────────────────┘
                                    ▼
                    ┌──────────────────────────────────────────────┐
                    │  Reporting (reporting/) → CERT-In OFFPST      │
                    │  format (Part 1 + Part 2) · MD + HTML         │
                    └──────────────────────────────────────────────┘
      store: SQLite finding DB + on-disk evidence packages (manifest.json)
```

## 3. Mapping to the Truth Labs 7-stage lifecycle

| Stage | Lifecycle step | Agent module |
|---|---|---|
| 1 | Scope validation & reconnaissance | `scope.py`, `recon/pe_recon.py` |
| 2 | Asset & attack-surface discovery | `recon/`, `analyzers/network.py` |
| 3 | Vulnerability discovery & analysis (Net/Infra/Web/API/SAST/DAST) | `analyzers/*` |
| 4 | Controlled validation / exploitation (non-destructive) | `orchestrator/agent.py` validation pass |
| 5 | Risk rating & technical QA | `cvss.py`, QA pass in `agent.py` |
| 6 | Reporting & management review | `reporting/certin_report.py` |
| 7 | Remediation validation & re-testing | `db.py` finding status + re-test CLI |

**Evidence rule enforced in code:** *NO EVIDENCE = NO COMPLETION.* Only `VALIDATED`/`REPRODUCED` findings enter the confirmed count; `DETECTED`/`NOT_REPRODUCIBLE`/`FALSE_POSITIVE` are tracked separately.

## 4. Coverage — the "various parameters"

- **Executable identification:** architecture, runtime (.NET vs native), signature, binary protections (ASLR/DEP/SEH/CFG), packing (section entropy), imphash.
- **Static:** unsafe code, embedded secrets/connection strings, weak validation logic, missing Authenticode signature.
- **Dynamic:** unexpected process/file/registry activity, DLL loading, exceptions/memory errors.
- **Filesystem:** weak install-dir ACLs, user-writable DLL search paths (DLL hijack), sensitive local storage, autoruns.
- **Network:** insecure comms, exposed ports/services, TLS weaknesses, sensitive data exposure.
- **Dependency:** known-vulnerable libraries / embedded components.
- **Thick-client business logic:** authorization / entitlement bypass, insecure file handling, local trust boundaries (OWASP Thick-Client ASVS baseline).
- **(Generalises to Testbed 1's web/API/mobile surface via the same registry + analyzer pattern.)**

## 5. CVSS v4.0 scoring rules

- Use a **validated CVSS v4.0 implementation** (the `cvss` library) — never invent a number from the description.
- Claude proposes metrics from *verified evidence*; the scoring engine validates the vector and derives score + severity.
- **Do not default `AV:N`** — a locally installed desktop app is usually `AV:L`.
- Store per finding: version 4.0, base score, vector string, severity, metric rationale, evidence references.
- Report **CVSS severity and business risk separately.**

## 6. CERT-In report output (Para VI, mandatory)

- **Part 1 Executive Summary:** overview, summary of findings, key observations & critical risks, testing methodology; manpower table; standards/frameworks/scoring table; vulnerable location/parameter table; tools table.
- **Part 2 Detailed Report:** one block per finding with every mandatory field — Name, Vulnerable Point/Location, Path/Port/URL, Parameter, CVE/CWE, CVSS/EPSS, Description, PoC + reproduction steps with timestamped screenshots, Workaround/Recommendations. **Blank fields are not permitted → auto-filled "N/A".**
- Screenshots stamped with **exact date/time + URL/IP** (CERT-In requirement), via the evidence engine.
- Separate report per testbed, PDF-ready HTML.

## 7. Build stages (executed in this session)

1. **Core:** config, data model, SQLite store, scope/authorization, tool registry, execution broker.
2. **Sensors:** pure-Python PE/.NET recon (always runs); analyzer adapters that drive external tools via the broker and **degrade gracefully** to `SKIPPED` when a tool isn't installed; CVSS + evidence engines.
3. **Brain + output:** deterministic planner (+ optional Claude planner), agent loop (discovery → validation → scoring → QA), CERT-In report generator, CLI + optional Streamlit UI.
4. **Proof:** end-to-end demo run against a benign placeholder binary that produces a real CERT-In-format sample report.

## 8. Autonomous decisions taken (no input requested)

| Decision | Choice | Why |
|---|---|---|
| Language / runtime | Python 3.12 | Already present; matches blueprint |
| Finding store | SQLite (not PostgreSQL) | Runs with zero setup; swappable |
| CVSS engine | `cvss` library (v4.0) | Validated, avoids hand-rolled scoring |
| Orchestrator | Claude API + deterministic fallback | Runs offline for the demo; Claude optional |
| Tool execution | Allowlisted broker, list-args, no shell | Safe, auditable, matches policy-broker design |
| PDF | Self-contained HTML (print-to-PDF) | Avoids fragile native PDF deps on Windows |
| UI | CLI primary + Streamlit optional | CLI is runnable now; UI is the MVP front-end |
| Live testbed binaries | **Not auto-downloaded/executed** | Operating the agent on real binaries needs the full toolchain + is a human-gated run; the agent is built to target them and documented to do so |

## 9. Scope & safety guardrails (enforced, not just documented)

- Targets restricted to an explicit allowlist (path + SHA-256) and authorized hosts/IPs.
- No destructive actions, no real payments, no modifying real files, nothing outside scope.
- High-risk tool templates require an approval gate.
- A *Free-Version indicator screenshot is not a license-bypass PoC* — entitlement bypass must be demonstrated against a protected function (encoded as a validation requirement).

## 10. How to operate it against the real testbeds (post-build runbook)

1. Download the testbed package from the OFFPST FTP into an **isolated Windows VM** (not the host).
2. Add the binary to `config/scope.yaml` (path + SHA-256) and set `approval` gates.
3. Install the tool subset the target needs (native → Ghidra/WinDbg/Procmon; .NET → ILSpy/dnSpyEx).
4. `python -m certin_vapt.cli assess --target <path> --scope config/scope.yaml --out out/<testbed>`.
5. Review validated findings, attach manual screenshots where required, export the CERT-In report per testbed.

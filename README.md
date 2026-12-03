# VAPT-Agent — CERT-In OFFPST AI VAPT Agents

Claude-orchestrated Vulnerability Assessment & Penetration Testing agents built for the
CERT-In OFFPST practical skill test. Two dedicated agents, one per testbed:

| Folder | Testbed | Target surface |
|---|---|---|
| [`aibrowser-agent/`](aibrowser-agent/) | **Testbed 1 — AI Browser** | desktop client + Dockerised search server + HTTP API + QR pairing (Android/APK out of scope) |
| [`modernpaint-agent/`](modernpaint-agent/) | **Testbed 2 — ModernPaint** | Windows thick client |

Both share the same proven core — a policy/tool **broker** (allowlist, list-argv, no shell,
timeouts, approval gates), an **evidence engine** (SHA-256, manifests, timestamped screenshots),
a validated **CVSS v4.0** scorer (AV:L default for local apps), and a **CERT-In OFFPST report**
generator. The AI Browser agent additionally enforces: automated analysis is **Detected-only**
(promotion is human-gated via `validation_cli`), the agent's own directories are never reported
as findings, and coverage gaps are tracked separately from findings.

> **⚠️ Keep this repository PRIVATE.** The CERT-In OFFPST rules of engagement prohibit publishing
> or referencing any detail related to the tests. This repo references testbed identities, findings
> and reports and must not be public.

See each agent's `README.md` for install/run instructions. Assessment outputs (`out/`), finding
databases, evidence and local scope files are git-ignored and are **not** committed.

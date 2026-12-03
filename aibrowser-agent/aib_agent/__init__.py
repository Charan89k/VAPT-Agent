"""AI Browser (CERT-In OFFPST Testbed 1) VAPT Agent.

A dedicated agent for the AI Browser testbed: Dockerised search server + its
server-side HTTP API + the desktop executable. (Android/APK is out of scope.)

Ported from the proven ModernPaint (Testbed 2) architecture — tool broker,
evidence engine, CVSS v4.0, CERT-In report — with hard-rule fixes:
  * automated analysis never promotes past Detected (human-only validation gate),
  * the agent's own workspace is never reported as a finding,
  * coverage gaps are tracked separately from findings.
"""
__version__ = "0.1.0"
PROJECT_ID = "TLI-AIB-2026-001"

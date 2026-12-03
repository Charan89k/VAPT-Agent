"""AI Browser Android APK VAPT Agent (CERT-In OFFPST — Testbed 1, mobile).

A dedicated agent for the AI Browser Android app (`.apk`). Shares the proven core
(broker, evidence engine, CVSS v4.0, CERT-In report, coverage, human-gated
validation) with the desktop/server agent; the analyzers are Android-specific and
follow OWASP MASVS/MASTG. Automated analysis is Detected-only; promotion is
human-gated via validation_cli.
"""
__version__ = "0.1.0"
PROJECT_ID = "TLI-AIB-2026-001-APK"

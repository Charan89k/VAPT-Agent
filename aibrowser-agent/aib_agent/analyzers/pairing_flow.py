"""QR-pairing / trust-establishment flow checks.

The AI Browser pairs the client to the search server via a QR code. This
analyzer verifies the pairing/trust flow's security properties where observable
without a GUI, and records the GUI/dynamic portions as manual-required.
"""
from __future__ import annotations

import urllib.request

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "search_server"


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    server = ctx.profile.get("server", {}) or {}
    base = (server.get("base_url") or "").rstrip("/")
    pair_ep = (server.get("endpoints", {}) or {}).get("pair")  # e.g. /api/pair

    if not base or not pair_ep:
        ctx.coverage.manual("QR pairing / trust flow", COMP,
                            detail="Pairing endpoint/server not available in this run.",
                            required_step=("With the server running, capture the QR/pairing exchange; verify the "
                                           "pairing token is high-entropy, single-use, short-TTL, and bound to the "
                                           "device; confirm an unpaired client cannot call protected APIs."))
        return []

    url = base + pair_ep
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=4) as r:
            body = r.read(8000).decode("utf-8", "replace")
            status = r.status
    except Exception as e:
        ctx.coverage.gap("QR pairing / trust flow", COMP, detail=f"{url}: {e}",
                         required_step="Confirm the correct pairing endpoint and method.")
        return findings

    # If the pairing token/material is served with no challenge, flag as Detected.
    if status == 200 and _looks_like_pairing_material(body):
        fd = new_finding(ctx, title="Pairing material served without authentication/challenge",
                         category="dynamic", component=COMP, cwe="CWE-306",
                         description=f"GET {url} returned pairing material without any challenge or authentication.",
                         root_cause="Pairing endpoint does not require proof-of-presence/authorization.",
                         technical_impact="An attacker who reaches the endpoint may pair without the legitimate QR scan.",
                         remediation="Require proof-of-presence (scanned nonce), bind token to device, single-use, short TTL.",
                         location=pair_ep, path_port_url=url,
                         references=["https://cwe.mitre.org/data/definitions/306.html"],
                         poc_steps=[f"GET {url} returns pairing material with no challenge (see evidence).",
                                    "Human must confirm a full unauthorized pairing end-to-end."])
        propose_metrics(fd, {"PR": ("N", "no auth"), "VI": ("H", "unauthorized trust establishment")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, f"pairing response {url}", body[:1500]))
        findings.append(fd)
    else:
        ctx.coverage.covered("QR pairing / trust flow", COMP, f"{pair_ep} -> {status} (no open pairing material)")
    # token-strength analysis still needs a captured token across a real pairing
    ctx.coverage.manual("Pairing token strength", COMP,
                        required_step="Capture an issued pairing token and assess entropy/TTL/single-use/device-binding.")
    return findings


def _looks_like_pairing_material(body: str) -> bool:
    b = body.lower()
    return any(k in b for k in ("token", "secret", "pair", "qr", "session", "device"))

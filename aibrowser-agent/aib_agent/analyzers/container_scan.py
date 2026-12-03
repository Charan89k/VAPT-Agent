"""Container / server-binary static posture.

- Image CVE scan via Trivy, or Syft (SBOM) -> Grype, through the broker.
- docker-compose misconfiguration review (if a compose file is in the package).
- Static PE review of the search-server executable.
Everything degrades to a coverage record (never a fabricated finding) when a
tool, image, or binary is absent.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from ..models import Finding
from ..recon import recon_target
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "container"


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    comps = ctx.profile.get("components", {})
    server = comps.get("search_server", {}) or {}
    server_path = server.get("path")

    # --- image CVE scan (broker; skips if tool/image absent) --------------
    image_ref = ctx.profile.get("container", {}).get("image")
    if image_ref:
        r = ctx.broker.run("trivy", "image", {"image": image_ref,
                                              "out_file": str(ctx.broker.run_dir / "trivy.json")})
        if r.status == "ok":
            ctx.coverage.covered("Container image CVE scan", COMP, f"trivy scanned {image_ref}")
            ctx.evidence.capture_file("TRIVY", "trivy image scan", r.stdout_path, source_tool="trivy")
        else:
            ctx.coverage.blocked("Container image CVE scan", COMP,
                                 detail=f"trivy status={r.status} ({r.note})",
                                 required_step="Install Trivy and provide the built image ref, then re-run.")
    else:
        ctx.coverage.blocked("Container image CVE scan", COMP,
                             detail="No image reference in profile (server ships as an exe; image is built at runtime).",
                             required_step="Start the server, capture the image it builds/pulls, set container.image, re-run.")

    # --- compose misconfig review (pure-python, if present) ---------------
    compose = _find_compose(ctx)
    if compose:
        findings += _review_compose(ctx, compose)
    else:
        ctx.coverage.gap("docker-compose misconfiguration review", COMP,
                         detail="No docker-compose.y(a)ml found in the package.",
                         required_step="If the server generates a compose file at runtime, capture and review it.")

    # --- server binary static review (real PE recon if extracted) ---------
    if server_path and Path(server_path).exists():
        st = recon_target(server_path)
        ctx.coverage.covered("Search-server binary identification", COMP,
                             f"type={st.type} arch={st.arch} signed={st.recon.get('authenticode_signed')}")
        if st.recon.get("is_pe") and not st.recon.get("authenticode_signed"):
            fd = new_finding(ctx, title="Search-server executable is not Authenticode-signed",
                             category="static", component="search_server", cwe="CWE-347",
                             description="The search-server executable has no valid Authenticode signature.",
                             root_cause="No embedded code-signing certificate.",
                             technical_impact="Server binary integrity/authenticity cannot be verified.",
                             remediation="Sign the server binary; verify signature on deploy.",
                             location=st.name, path_port_url=st.path,
                             references=["https://cwe.mitre.org/data/definitions/347.html"])
            propose_metrics(fd, {"VI": ("L", "server-binary integrity unverifiable"), "AV": ("L", "local")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "server signature absent",
                                f"sha256={st.sha256}"))
            findings.append(fd)
        secrets = (st.recon.get("secret_hits") or {})
        if any(k in secrets for k in ("generic_api_key", "password_assignment", "sql_conn_string", "private_key_block")):
            fd = new_finding(ctx, title="Possible hard-coded secret in search-server binary",
                             category="static", component="search_server", cwe="CWE-798",
                             description="Secret-like strings found in the server executable.",
                             root_cause="Secrets embedded in the server binary.",
                             technical_impact="Credential recovery enabling backend access.",
                             remediation="Externalise secrets to protected storage; rotate.",
                             location=st.name, path_port_url=st.path,
                             references=["https://cwe.mitre.org/data/definitions/798.html"])
            propose_metrics(fd, {"VC": ("H", "secrets recoverable"), "PR": ("L", "local read")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "server secret-pattern keys",
                                str(list(secrets.keys()))))
            findings.append(fd)
    else:
        ctx.coverage.blocked("Search-server binary static review", COMP,
                             detail="Server exe not extracted (archive encrypted / not present).",
                             required_step="Extract AI-Browser-Search-Server-*.exe and set components.search_server.path.")
    return findings


def _find_compose(ctx: AnalyzerContext):
    roots = ctx.profile.get("package_roots", []) or []
    for root in roots:
        rp = Path(root)
        if not rp.exists():
            continue
        for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            for hit in rp.rglob(name):
                return hit
    return None


def _review_compose(ctx: AnalyzerContext, compose_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
    except Exception as e:
        ctx.coverage.gap("docker-compose misconfiguration review", COMP, detail=f"parse error: {e}")
        return findings
    ctx.coverage.covered("docker-compose misconfiguration review", COMP, f"reviewed {compose_path.name}")
    for svc, spec in (data.get("services", {}) or {}).items():
        if not isinstance(spec, dict):
            continue
        if spec.get("privileged"):
            fd = new_finding(ctx, title=f"Privileged container in compose ({svc})",
                             category="config", component=COMP, cwe="CWE-250",
                             description=f"Service '{svc}' runs privileged, granting broad host access.",
                             root_cause="privileged: true in compose.",
                             technical_impact="Container escape risk / host compromise.",
                             remediation="Remove privileged; grant only required capabilities.",
                             location=str(compose_path), parameter=f"services.{svc}.privileged",
                             references=["https://cwe.mitre.org/data/definitions/250.html"])
            propose_metrics(fd, {"VC": ("H", "host access"), "VI": ("H", "host access"), "VA": ("H", "host access")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "compose service", str(spec)[:1000]))
            findings.append(fd)
        for vol in (spec.get("volumes", []) or []):
            if isinstance(vol, str) and vol.startswith(("/var/run/docker.sock", "/:", "/etc")):
                fd = new_finding(ctx, title=f"Sensitive host mount in compose ({svc})",
                                 category="config", component=COMP, cwe="CWE-668",
                                 description=f"Service '{svc}' mounts sensitive host path: {vol}.",
                                 root_cause="Host path exposed into container.",
                                 technical_impact="Docker-socket / host filesystem exposure enabling escape.",
                                 remediation="Remove the mount or scope it tightly read-only.",
                                 location=str(compose_path), parameter=vol,
                                 references=["https://cwe.mitre.org/data/definitions/668.html"])
                propose_metrics(fd, {"VI": ("H", "host write"), "VC": ("H", "host read")})
                ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "compose volume", vol))
                findings.append(fd)
    return findings

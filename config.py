"""Central configuration for the VAPT AI Assessment Agent.

The agent itself is target-agnostic: it loads a target PROFILE (an
application under test) from targets/<target_id>.yaml and derives every
app-specific path/setting from that. ModernPaint is the first target used
to build and validate this agent - the next one (e.g. Testbed 1 "AI
Browser") is added as a new file in targets/, not by editing this module.

Usage:
    from config import load_target
    target = load_target("modernpaint")   # or os.environ["VAPT_TARGET"]
    target.workspace_root, target.exe_path, target.folders, ...
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).parent
TARGETS_DIR = REPO_ROOT / "targets"
TOOLS_YAML_PATH = REPO_ROOT / "tools.yaml"
SCHEMA_PATH = REPO_ROOT / "schema.sql"

# ANTHROPIC_API_KEY lives only in .env / the environment; the SDK reads it itself.
load_dotenv(REPO_ROOT / ".env")
ORCHESTRATOR_MODEL = os.environ.get("ORCHESTRATOR_MODEL", "claude-opus-5-5")


def api_client():
    """Anthropic client for the agents; fails clearly when no key is configured
    (the SDK otherwise raises a bare TypeError on the first request)."""
    if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
        raise ValueError(f"No ANTHROPIC_API_KEY set. Add it to {REPO_ROOT / '.env'} "
                         f"(see .env.example); never put it in a YAML file.")
    import anthropic
    return anthropic.Anthropic()

LOCAL_FINDING_NOTICE = "N/A — Local Windows application vulnerability."


class ConfigError(Exception):
    """A target/environment misconfiguration caught at startup, before any tool runs."""


def has_api_key() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


def validate_target(target: "Target", registry=None, *, require_api_key: bool = False,
                    check_paths: bool = True) -> list[str]:
    """Fail loudly at startup on a misconfiguration; return non-fatal warnings.

    Raises ConfigError (listing every problem) when:
      - the target's exe_path or app_dir does not exist (check_paths; skip off-host
        where the Windows paths are not mounted), or
      - require_api_key and no ANTHROPIC_API_KEY/ANTHROPIC_AUTH_TOKEN is set.

    Warnings (returned, not raised): network-scope tools are in the registry while
    authorised_testbed_ips is empty - they will refuse to run until scope is set
    (the broker enforces this at run time; this is the early heads-up). The
    deterministic phases need no API key, so require_api_key defaults False; the
    agents and the settings API pass True.
    """
    errors: list[str] = []
    if check_paths:
        if not Path(target.exe_path).exists():
            errors.append(f"exe_path does not exist: {target.exe_path}")
        if not Path(target.app_dir).exists():
            errors.append(f"app_dir does not exist: {target.app_dir}")
    if require_api_key and not has_api_key():
        errors.append("ANTHROPIC_API_KEY is not set (add it to .env or the environment; "
                      "see .env.example). The agentic flow cannot run without it.")
    if errors:
        raise ConfigError(
            f"Target '{target.target_id}' failed startup validation:\n  - "
            + "\n  - ".join(errors))

    warnings: list[str] = []
    if registry is not None:
        scope_tools = sorted(t.name for t in (registry.get(n) for n in registry.all_names())
                             if t.scope_restriction)
        if scope_tools and not target.authorised_testbed_ips:
            warnings.append(
                f"network-scope tools {scope_tools} are registered but "
                f"authorised_testbed_ips is empty; they will refuse to run until it is set.")
    return warnings

FOLDER_NAMES = {
    "prep": "01_Testbed_Preparation",
    "discovery": "02_Application_Discovery",
    "static": "03_Static_Analysis",
    "dynamic": "04_Dynamic_Analysis",
    "windows_security": "05_Windows_Security",
    "network": "06_Network_Analysis",
    "dependency": "07_Dependency_Analysis",
    "findings": "08_Vulnerability_Findings",
    "screenshots": "09_POC_Screenshots",
    "tool_outputs": "10_Tool_Outputs",
    "final_report": "11_Final_Report",
    "pdf_submission": "12_PDF_Submission",
}


@dataclass
class Target:
    target_id: str
    display_name: str
    exe_path: str
    app_dir: str
    exe_name: str
    technology: str
    project_id: str
    workspace_root: Path
    authorised_testbed_ips: list[str] = field(default_factory=list)
    offpst_testbed_number: int | None = None
    report_deadline: str | None = None
    # Some apps ship a thin launcher in app_dir and unpack the real binaries
    # elsewhere (ModernPaint -> %LOCALAPPDATA%\ModernPaint\runtime). Phases that
    # inventory/scan files (2,4,5,7) must cover both, or they miss the whole app.
    runtime_dir: str | None = None
    # What the app IS and its attack surface, in free text, so the research agent
    # reasons about the RIGHT weakness classes instead of a hardcoded assumption.
    # Set per target in targets/<id>.yaml; falls back to a generic prompt if unset.
    app_class: str | None = None
    app_description: str | None = None
    # Optional inputs for the wide-scan sweep (orchestrator/phase_wide_scan.py), so
    # input-hungry tools (steg, registry) have real material. All optional: a tool
    # whose params can't be resolved is skipped (logged), never run with junk.
    evidence_image_dir: str | None = None      # dir of images for steg/metadata tools
    steg_carrier_wsl: str | None = None         # WSL path to a steghide carrier (stegseek/stegdetect)
    wordlist_wsl: str | None = None             # WSL path to a wordlist (stegseek)
    registry_keys: list[str] = field(default_factory=list)  # app registry keys for accesschk_registry

    @property
    def scan_roots(self) -> list[str]:
        """Every directory a file/permission/dependency scan should cover:
        the install dir plus any separate runtime dir. De-duplicated, order kept."""
        roots = [self.app_dir]
        if self.runtime_dir and self.runtime_dir not in roots:
            roots.append(self.runtime_dir)
        return roots

    @property
    def folders(self) -> dict[str, Path]:
        return {key: self.workspace_root / name for key, name in FOLDER_NAMES.items()}

    @property
    def db_path(self) -> Path:
        return self.workspace_root / f"{self.target_id}_agent.db"

    def ensure_workspace_exists(self) -> None:
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        for path in self.folders.values():
            path.mkdir(parents=True, exist_ok=True)

    def set_technology(self, technology: str) -> None:
        """Called by the agent itself once Phase 1-2 recon determines
        native vs .NET - never hand-set this before recon actually runs."""
        self.technology = technology
        path = TARGETS_DIR / f"{self.target_id}.yaml"
        if path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            data["technology"] = technology
            path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def load_target(target_id: str | None = None) -> Target:
    """Load a target profile from targets/<target_id>.yaml.

    target_id defaults to the VAPT_TARGET env var, then to 'modernpaint'
    (the first/demo target) if neither is set.
    """
    target_id = target_id or os.environ.get("VAPT_TARGET", "modernpaint")
    path = TARGETS_DIR / f"{target_id}.yaml"
    if not path.exists():
        available = [p.stem for p in TARGETS_DIR.glob("*.yaml")]
        raise FileNotFoundError(
            f"No target profile at {path}. Available targets: {available}. "
            f"See targets/README.md to add a new one."
        )

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Target(
        target_id=data["target_id"],
        display_name=data["display_name"],
        exe_path=data["exe_path"],
        app_dir=data["app_dir"],
        exe_name=data["exe_name"],
        technology=data.get("technology", "unknown"),
        project_id=data["project_id"],
        workspace_root=Path(data["workspace_root"]),
        authorised_testbed_ips=data.get("authorised_testbed_ips", []),
        offpst_testbed_number=data.get("offpst_testbed_number"),
        report_deadline=data.get("report_deadline"),
        runtime_dir=data.get("runtime_dir"),
        app_class=data.get("app_class"),
        app_description=data.get("app_description"),
        evidence_image_dir=data.get("evidence_image_dir"),
        steg_carrier_wsl=data.get("steg_carrier_wsl"),
        wordlist_wsl=data.get("wordlist_wsl"),
        registry_keys=data.get("registry_keys", []),
    )

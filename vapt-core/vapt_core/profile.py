"""Target profile loading and validation.

A profile is the only thing that changes between targets. Example:

    target_id: acme_portal
    display_name: "ACME customer portal"
    engagement:
      client: "ACME Ltd"
      authorised_by: "Jane Doe, CISO"       # who signed the authorisation
      authorisation_ref: "SOW-2026-014"
    scope:
      allowed_hosts: ["portal.acme.test", "127.0.0.1:8080"]
      max_requests: 300
      min_interval_s: 0.2
    components:
      - name: portal
        type: web_app
        base_url: "https://portal.acme.test"
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml


class ProfileError(Exception):
    """The profile is incomplete or unsafe to run; raised before any traffic."""


@dataclass
class Component:
    name: str
    type: str
    settings: dict[str, Any] = field(default_factory=dict)


@dataclass
class Scope:
    allowed_hosts: list[str]
    max_requests: int = 300
    min_interval_s: float = 0.2


@dataclass
class TargetProfile:
    target_id: str
    display_name: str
    engagement: dict[str, Any]
    scope: Scope
    components: list[Component]
    source_path: str = ""


def host_key(url: str) -> str:
    """'host' or 'host:port' as written in allowed_hosts (port only if explicit)."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return f"{host}:{parts.port}" if parts.port else host


def load_profile(path: str | Path) -> TargetProfile:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    errors: list[str] = []

    target_id = str(raw.get("target_id") or "").strip()
    if not target_id:
        errors.append("target_id is required")
    engagement = raw.get("engagement") or {}
    if not str(engagement.get("authorised_by") or "").strip():
        errors.append("engagement.authorised_by is required: name who authorised this test")

    scope_raw = raw.get("scope") or {}
    allowed = [str(h).lower() for h in (scope_raw.get("allowed_hosts") or [])]
    if not allowed:
        errors.append("scope.allowed_hosts is empty: nothing may be tested until it is set")
    scope = Scope(allowed_hosts=allowed,
                  max_requests=int(scope_raw.get("max_requests", 300)),
                  min_interval_s=float(scope_raw.get("min_interval_s", 0.2)))

    components: list[Component] = []
    for i, c in enumerate(raw.get("components") or []):
        if not c.get("name") or not c.get("type"):
            errors.append(f"components[{i}] needs name and type")
            continue
        settings = {k: v for k, v in c.items() if k not in ("name", "type")}
        components.append(Component(str(c["name"]), str(c["type"]), settings))
    if not components:
        errors.append("components is empty")

    for c in components:
        base = c.settings.get("base_url")
        if base and allowed and host_key(base) not in allowed:
            errors.append(f"component '{c.name}' base_url host {host_key(base)!r} "
                          f"is not in scope.allowed_hosts")

    if errors:
        raise ProfileError(f"Profile {path} is not runnable:\n  - " + "\n  - ".join(errors))
    return TargetProfile(target_id, str(raw.get("display_name") or target_id), engagement,
                         scope, components, str(path))

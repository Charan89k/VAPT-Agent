"""Component-type plugins. Each takes a PluginContext and returns findings.

Adding a target type means adding one module here and one entry below; the
core (profile, scope, store, validation, report) does not change.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..http import ScopedClient
from ..models import Coverage, Finding
from ..profile import Component, TargetProfile
from ..store import RunStore


@dataclass
class PluginContext:
    profile: TargetProfile
    component: Component
    client: ScopedClient
    store: RunStore
    coverage: Coverage


PluginFn = Callable[[PluginContext], list[Finding]]

# Types still served by the per-testbed agents in this repo; they get ported
# into this registry one at a time. Until then the core records them as
# blocked coverage instead of silently skipping them.
NOT_YET_PORTED = {
    "windows_exe": "modernpaint-agent / orchestrator phases 1-7",
    "android_apk": "aibrowser-apk-agent",
    "docker_service": "aibrowser-agent (container_scan, docker_exposure)",
}


def registry() -> dict[str, PluginFn]:
    from . import web_app
    return {"web_app": web_app.run, "api": web_app.run}

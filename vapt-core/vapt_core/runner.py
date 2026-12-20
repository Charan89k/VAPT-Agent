"""Runs every component of a target profile through its plugin."""
from __future__ import annotations

import time
from pathlib import Path

from .http import ScopedClient
from .models import Coverage, now_iso
from .plugins import NOT_YET_PORTED, PluginContext, registry
from .profile import TargetProfile
from .store import RunStore


def run(profile: TargetProfile, runs_root: str | Path = "runs", *,
        verify_tls: bool = True) -> RunStore:
    run_dir = Path(runs_root) / profile.target_id / time.strftime("%Y%m%d-%H%M%S")
    store = RunStore(run_dir)
    store.set_meta(target_id=profile.target_id, display_name=profile.display_name,
                   engagement=profile.engagement, started_at=now_iso(),
                   allowed_hosts=profile.scope.allowed_hosts, profile=profile.source_path)
    client = ScopedClient(profile.scope, verify_tls=verify_tls)
    coverage = Coverage()
    plugins = registry()
    for comp in profile.components:
        fn = plugins.get(comp.type)
        if fn is None:
            where = NOT_YET_PORTED.get(comp.type)
            coverage.blocked(f"{comp.type} assessment", comp.name,
                             f"Type '{comp.type}' is not in the generic core yet"
                             + (f"; it is still handled by {where}." if where else "."),
                             "Port the plugin, or run the existing agent for this component.")
            continue
        fn(PluginContext(profile, comp, client, store, coverage))
    store.save_coverage(coverage)
    store.save_requests(client.log)
    store.set_meta(finished_at=now_iso(), requests_sent=client.sent,
                   refused_out_of_scope=client.refused)
    return store

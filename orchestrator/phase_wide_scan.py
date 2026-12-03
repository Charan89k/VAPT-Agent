"""Wide-scan sweep: run EVERY applicable registry tool for a broad evidence base.

Rationale: the deterministic phases run a curated subset; this sweep exercises the
whole tools.yaml arsenal so the research agent sees the widest possible attack
surface (which yields more, and more accurate, hypotheses - accuracy is still
enforced downstream by the research -> proof -> human-confirm gates, never here).

Guarantees (the project's gates are NOT relaxed):
  * A tool whose params cannot be resolved from the target is SKIPPED (logged with
    the reason), never run with junk input.
  * A tool gated to a technology branch it doesn't match is skipped.
  * Approval-gated tools run ONLY when approve_local=True (same-user, local).
  * Network-scope tools are left to the broker's scope guard (refused unless
    authorised_testbed_ips is set) - this sweep never sets scope.

    python -m orchestrator.orchestrator --target modernpaint --wide
    python -m orchestrator.orchestrator --target modernpaint --wide --wide-approve
"""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path

from broker import tool_broker
from broker.registry import ToolRegistry
from config import Target


def _running_pid(exe_name: str) -> str | None:
    img = exe_name if exe_name.lower().endswith(".exe") else exe_name + ".exe"
    try:
        out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {img}", "/NH"],
                             capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == img.lower() and parts[1].isdigit():
            return parts[1]
    return None


def _shop_port(pid: str | None) -> str | None:
    """A 127.0.0.1 LISTENING port owned by the target pid (e.g. its embedded web server)."""
    if not pid:
        return None
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[3] == "LISTENING" and p[4] == str(pid) and p[1].startswith("127.0.0.1:"):
            return p[1].rsplit(":", 1)[-1]
    return None


def _first_text_file(target: Target) -> str | None:
    exts = {".txt", ".json", ".ini", ".cfg", ".conf", ".log", ".xml", ".yaml", ".yml"}
    for root in target.scan_roots:
        p = Path(root)
        if not p.is_dir():
            continue
        for f in sorted(p.rglob("*")):
            if f.is_file() and f.suffix.lower() in exts and f.stat().st_size <= 1_000_000:
                return str(f)
    return None


def _first_image(image_dir: str | None) -> str | None:
    if not image_dir or not Path(image_dir).is_dir():
        return None
    for f in sorted(Path(image_dir).iterdir()):
        if f.suffix.lower() in {".png", ".bmp", ".jpg", ".jpeg", ".gif"}:
            return str(f)
    return None


class _Ctx:
    def __init__(self, target: Target):
        self.t = target
        self.pid = _running_pid(target.exe_name)
        self.text_file = _first_text_file(target)
        self.image = _first_image(target.evidence_image_dir)
        self.image_dir = target.evidence_image_dir
        jar = Path(r"C:\vapt-agent\tools\stegexpose\StegExpose.jar")
        self.stegexpose_jar = str(jar) if jar.exists() else None
        base = target.folders["tool_outputs"] / "wide_scan"
        base.mkdir(parents=True, exist_ok=True)
        self.out = base
        self.port = _shop_port(self.pid)   # the target's embedded web-server port, if up
        self.web_wordlist = str(base / "web_wordlist.txt")
        if not Path(self.web_wordlist).exists():
            Path(self.web_wordlist).write_text("\n".join(
                ["api", "admin", "shop", "login", "register", "buy", "license", "items", "list",
                 "topup", "refund", "user", "users", "config", "static", "assets", "app.js",
                 "shop.css", "index.html", "api/admin", "api/license", "api/buy", "api/items"]),
                encoding="utf-8")


def _builders(t: Target, c: _Ctx):
    """tool_name -> (params dict, approved) or (None, 'skip reason')."""
    ok = lambda d, approved=False: (d, approved)
    sk = lambda why: (None, why)
    B = {
        "get_process_info":      ok({"exe_name": t.exe_name}),
        "get_file_hash":         ok({"exe_path": t.exe_path}),
        "get_file_properties":   ok({"exe_path": t.exe_path}),
        "detect_it_easy":        ok({"exe_path": t.exe_path}),
        "sigcheck":              ok({"exe_path": t.exe_path}),
        "list_app_files":        ok({"app_dir": t.app_dir}),
        "ilspy_decompile":       ok({"exe_path": t.exe_path, "output_dir": str(c.out / "ilspy")}),
        "ghidra_headless_analyze": ok({"project_dir": str(c.out / "ghidra_project"), "exe_path": t.exe_path}),
        "floss_strings":         ok({"exe_path": t.exe_path}),
        "radare2_analyze":       ok({"exe_path": t.exe_path}),
        "de4dot_deobfuscate":    ok({"exe_path": t.exe_path, "output_path": str(c.out / "de4dot")}),
        "dllspy_scan":           ok({"exe_path": t.exe_path}),
        "robber_scan":           ok({"exe_path": t.exe_path}),
        "accesschk_directory":   ok({"app_dir": t.app_dir}),
        "craft_carrier":         ok({"kind": "oversize", "out_path": str(c.out / "crafted_carrier.bin")}),
        "lsb_custom_analyze":    ok({"image": c.image, "expect": ""}) if c.image else sk("needs evidence_image_dir"),
        "zsteg_scan":            ok({"image": c.image}) if c.image else sk("needs evidence_image_dir"),
        "exiftool_meta":         ok({"image": c.image}) if c.image else sk("needs evidence_image_dir"),
        "stegexpose_batch":      ok({"stegexpose_jar": c.stegexpose_jar, "image_dir": c.image_dir})
                                     if (c.stegexpose_jar and c.image_dir) else sk("needs StegExpose.jar + evidence_image_dir"),
        "stegseek_crack":        ok({"image": t.steg_carrier_wsl, "wordlist": t.wordlist_wsl})
                                     if (t.steg_carrier_wsl and t.wordlist_wsl) else sk("needs steg_carrier_wsl + wordlist_wsl"),
        "stegdetect_scan":       ok({"image": t.steg_carrier_wsl}) if t.steg_carrier_wsl else sk("needs steg_carrier_wsl"),
        "aletheia_detect":       ok({"image": t.steg_carrier_wsl}) if t.steg_carrier_wsl else sk("needs steg_carrier_wsl"),
        "binwalk_extract":       ok({"image": t.steg_carrier_wsl}) if t.steg_carrier_wsl else sk("needs steg_carrier_wsl (WSL path)"),
        "read_text_file":        ok({"file_path": c.text_file}) if c.text_file else sk("no app text file found"),
        "accesschk_registry":    ok({"registry_path": t.registry_keys[0]}) if t.registry_keys else sk("needs registry_keys"),
        "tcpview_snapshot":      ok({"pid": c.pid}) if c.pid else sk("app not running (no pid)"),
        "memory_dump_strings":   ok({"pid": c.pid, "min_len": "6"}, True) if c.pid else sk("app not running (no pid)"),
        "procmon_start_capture": ok({"pml_path": str(c.out / "capture.pml")}, True),
        "procmon_stop_and_export": ok({"pml_path": str(c.out / "capture.pml"), "csv_path": str(c.out / "capture.csv")}),
        "procmon_dll_search":    ok({"csv_path": str(c.out / "capture.csv"), "app_dir": t.app_dir, "process": t.exe_name + ".exe"})
                                     if (c.out / "capture.csv").exists() else sk("needs a ProcMon CSV (run phase 3 first)"),
        "nmap_authorised_scan":  sk("network-scope: left to broker scope guard / set authorised_testbed_ips"),
        "wireshark_capture":     ok({"interface": "1", "duration_seconds": "3", "pcap_path": str(c.out / "cap.pcapng")}, True),
        "dependency_check":      sk("handled by phase 7 (NVD property file)"),
        "run_dynamic_test_case": ok({"test_id": "MP-DYN-06", "exe_path": t.exe_path,
                                     "input_payload": base64.b64encode(b"A" * 256).decode()}),
        "run_crafted_input":     ok({"test_id": "WIDE-01", "exe_path": t.exe_path,
                                     "file_path": c.image}) if c.image else sk("needs an input file (evidence_image_dir)"),
        # --- Scout-integrated tools: web ones fire only when the embedded server is up
        #     (and, being approval:true, only under --wide-approve). Others stay manual. ---
        "ffuf_fuzz":    ok({"port": c.port, "fuzz_path": "FUZZ", "wordlist": c.web_wordlist,
                            "out_json": str(c.out / "ffuf.json")}, True) if c.port else sk("embedded server not running (no port)"),
        "nikto_scan":   ok({"port": c.port, "out_report": str(c.out / "nikto.json")}, True)
                            if c.port else sk("embedded server not running (no port)"),
        "curl_request": ok({"method": "GET", "port": c.port, "path": "/api/items",
                            "out_file": str(c.out / "curl.out"), "write_fmt": "%{http_code}"}, True)
                            if c.port else sk("embedded server not running (no port)"),
        "zap_baseline":   sk("heavy DAST - run via approval/manual"),
        "sqlmap_scan":    sk("needs a specific endpoint + JSON body - run via approval/manual"),
        "pebear_inspect": sk("GUI tool - manual review"),
        "hashcat_crack":  sk("needs a hash file (locally-obtained authorised hashes)"),
    }
    return B


def run(target: Target, db_conn, registry: ToolRegistry, approve_local: bool = False) -> dict:
    ctx = _Ctx(target)
    builders = _builders(target, ctx)
    rows = []
    print(f"[wide] sweeping {len(registry.all_names())} registry tools "
          f"(pid={ctx.pid}, images={'yes' if ctx.image else 'no'}, approve_local={approve_local})")
    for name in registry.all_names():
        tool = registry.get(name)
        # technology-branch gate
        if tool.condition and target.technology != "unknown":
            want = tool.condition.split("==")[-1].strip().strip("'\"")
            if target.technology != want:
                rows.append((name, "SKIP", f"condition: needs technology={want}")); continue
        built = builders.get(name)
        if built is None:
            rows.append((name, "SKIP", "no param builder")); continue
        params, approved = built
        if params is None:
            rows.append((name, "SKIP", approved)); continue  # approved holds the reason here
        if tool.requires_approval and not (approved and approve_local):
            rows.append((name, "SKIP", "approval-gated (use --wide-approve)")); continue
        try:
            r = tool_broker.execute_tool(name, params, db_conn, registry, target,
                                         approved=bool(approved and approve_local))
            snip = (r["stdout"] or r["stderr"] or "").strip().replace("\n", " ")[:80]
            rows.append((name, f"RAN exit={r['exit_code']}", snip))
        except tool_broker.ScopeViolation as e:
            rows.append((name, "REFUSED(scope)", str(e)[:80]))
        except tool_broker.ApprovalRequired:
            rows.append((name, "SKIP", "approval required"))
        except Exception as e:  # noqa: BLE001 - a bad tool must not abort the sweep
            rows.append((name, "ERROR", f"{type(e).__name__}: {e}"[:80]))

    ran = sum(1 for _, s, _ in rows if s.startswith("RAN"))
    summary = target.folders["tool_outputs"] / "wide_scan_coverage.txt"
    summary.write_text("\n".join(f"{n}\t{s}\t{d}" for n, s, d in rows), encoding="utf-8")
    for n, s, d in rows:
        print(f"[wide]   {n:26} {s:16} {d}")
    print(f"[wide] done: {ran}/{len(rows)} tools ran. Coverage -> {summary}")
    return {"ran": ran, "total": len(rows), "rows": rows, "coverage_file": str(summary)}

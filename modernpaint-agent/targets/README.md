# Adding a new target application

The agent (orchestrator, broker, `tools.yaml`, `schema.sql`) is written to be
**target-agnostic**. To point it at a new application — including Testbed 1
("AI Browser") once ModernPaint is done — you do NOT modify the core agent
code. You add a new target profile here instead:

1. Copy `_template.yaml` (or `modernpaint.yaml`) to `<new_target_id>.yaml` in this folder.
2. Fill in: `exe_path`, `app_dir` (or, for AI Browser, the three components:
   desktop `.exe`, Android `.apk`, and the Dockerised search server — this
   will need a small extension to the target schema below for multi-component
   targets; see "Multi-component targets" below), `project_id` (its own
   evidence-naming prefix, e.g. `TLI-AIB-2026-001`), `workspace_root` (its own
   isolated folder, e.g. `C:\TLI_OFFPST\AIBrowser`), and
   `authorised_testbed_ips`.
3. Run the agent with `--target <new_target_id>` (see root `README.md`).

Each target gets its own isolated workspace folder and its own SQLite DB
(`<workspace_root>\<target_id>_agent.db`), so evidence and findings never mix
between applications, and each target's OFFPST report stays a separate PDF
as the manual requires ("Separate reports must be submitted for each
testbed").

## What stays shared across every target

- `tools.yaml` — the tool registry. A tool like `get_file_hash` or
  `accesschk_directory` takes `exe_path`/`app_dir` as runtime params, so it
  works against any Windows application without modification.
- `broker/`, `orchestrator/`, `evidence/`, `scoring/` — the core agent logic.
- `schema.sql` — the same table shapes, one DB instance per target.

## What's genuinely target-specific (and will need real tool-category
additions, not just config, for a very different kind of app)

- **ModernPaint.exe** (Testbed 2): a single native/.NET Windows desktop exe —
  exactly what the current `tools.yaml` phases 1-7 are built for.
- **AI Browser** (Testbed 1): desktop app + **Android APK** + a **Dockerised
  search server**. The APK needs a genuinely different tool category (MobSF,
  JADX, Apktool, Frida, Objection, ADB — see the handoff doc's tool-stack
  discussion) and the Docker server needs basic container-security checks
  (exposed Docker API, default creds, image scanning). Budget time to add a
  `phase_mobile` and `phase_container` block to `tools.yaml` when you start
  that target — don't expect the ModernPaint tool set to cover it.

## Multi-component targets (for AI Browser specifically)

When you get there, extend a target YAML with a `components:` list instead
of a single `exe_path`, e.g.:

```yaml
target_id: ai_browser
components:
  - name: desktop
    type: windows_exe
    exe_path: "C:\\Path\\To\\AIBrowserDesktop.exe"
  - name: mobile
    type: android_apk
    apk_path: "C:\\Path\\To\\AIBrowser.apk"
  - name: search_server
    type: docker_service
    compose_path: "C:\\Path\\To\\docker-compose.yml"
```

The orchestrator loop would then run the matching phase set per component.
This is a deliberate v2 extension — don't build it until Testbed 2 (this
ModernPaint build) is actually working end to end.

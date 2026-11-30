#!/usr/bin/env bash
# deploy.sh - one-command setup of the VAPT agent on a new machine.
# Runs on Linux/macOS/WSL/Git-Bash. Idempotent. Does the SOFTWARE setup only:
#   1. Python venv (.venv) + pip install -r requirements.txt
#   2. scaffold .env from .env.example if missing (you add the key - never me)
#   3. verify the DB schema (scripts.migrate)
# It does NOT touch secrets, and it does NOT provision the Windows test VM or its
# native tools (DIE/FLOSS/Ghidra/etc.) - those are per-machine: see the printed
# next steps. Run it from the repo root after: git clone <repo> && cd modernpaint-agent
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "ERROR: $PY not found. Install Python 3.10+ first." >&2; exit 1; }

echo "== [1/3] venv + dependencies =="
[ -d .venv ] || "$PY" -m venv .venv
# shellcheck disable=SC1091
if [ -f .venv/bin/activate ]; then . .venv/bin/activate; else . .venv/Scripts/activate; fi  # Scripts = Git-Bash/Windows
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
python -c "import anthropic, PIL, yaml, cvss" && echo "deps OK"

echo "== [2/3] .env scaffold =="
if [ -f .env ]; then
  echo ".env already present (left untouched)."
else
  cp .env.example .env
  echo "created .env from .env.example - add ANTHROPIC_API_KEY (and optional NVD_API_KEY). Never commit it."
fi

echo "== [3/3] verify DB schema =="
python -m scripts.migrate || echo "(schema check reported an issue - review above)"

cat <<'NEXT'

== Software setup done. Per-machine steps left (not automated, by design) ==
  1. Put your key in .env:        ANTHROPIC_API_KEY=sk-ant-...     (secret; you add it)
  2. Windows test host/VM only:   powershell -File vm/install_tools.ps1   (DIE/FLOSS/Ghidra/AccessChk/Procmon/stego)
  3. Run the agent:
       - against a VM over SSH:   bash vm/run_all.sh
       - directly on a Windows test host:  python -m orchestrator.orchestrator --target <id> --phases 1,2,4,5,7,9
  Point it at another app by adding a target under targets/ (see targets/README.md). Findings stay Detected; a human confirms.
NEXT

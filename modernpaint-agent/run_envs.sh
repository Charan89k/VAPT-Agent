#!/usr/bin/env bash
# run_envs.sh — ModernPaint (CERT-In OFFPST Testbed 2) multi-environment runner.
#
# Runs the STATIC assessment across install-location environments, each to its
# own out/ folder, then prints a finding-count comparison. Static `assess` only
# PARSES the binary (safe). Copying/launching the binary dynamically, and the
# admin-vs-user and Win10-vs-Win11 dimensions, are per-machine: run this script
# again inside each isolated VM / under each account to cover them.
#
# Usage (from the agent dir, with the venv active or deps installed):
#   bash run_envs.sh
#   PYTHON=py bash run_envs.sh      # if 'python' isn't on PATH

set -u
cd "$(dirname "$0")"
PY="${PYTHON:-python}"
SRC="C:/TLI_OFFPST/ModernPaint/_download/vpro_confidential/ModernPaint.exe"
SCOPE="config/scope.yaml"
TB="Testbed 2 - ModernPaint"
SUMMARY=""

run () {  # <env-name> <target-path>
  local name="$1" target="$2" out line
  if [ ! -f "$target" ]; then echo "[$name] SKIP (missing: $target)"; return; fi
  echo ">>> [$name] assessing $target"
  out="$("$PY" -m certin_vapt.cli assess --target "$target" --scope "$SCOPE" --testbed "$TB" --out "out/$name" 2>&1)" || true
  line="$(printf '%s\n' "$out" | grep -E 'Findings:' | head -1)"
  echo "    ${line:-"(no result — see out/$name)"}"
  SUMMARY="${SUMMARY}  ${name}: ${line:-n/a}\n"
}

# Env 1 — static baseline (default extracted location)
run "env1_static" "$SRC"

# Env 2 — per-user install dir (surfaces writable-dir / DLL-search-order hijack)
PERUSER="${LOCALAPPDATA//\\//}/ModernPaint"
if mkdir -p "$PERUSER" 2>/dev/null && cp -f "$SRC" "$PERUSER/" 2>/dev/null; then
  run "env2_peruser" "$PERUSER/ModernPaint.exe"
else
  echo "[env2_peruser] SKIP (could not write $PERUSER)"
fi

# Env 3 — Program Files (needs an ELEVATED terminal; skips cleanly otherwise)
PF="C:/Program Files/ModernPaint"
if mkdir -p "$PF" 2>/dev/null && cp -f "$SRC" "$PF/" 2>/dev/null; then
  run "env3_programfiles" "$PF/ModernPaint.exe"
else
  echo "[env3_programfiles] SKIP (run in an elevated/admin terminal to populate Program Files)"
fi

# Env 4 — full tooling (more analyzers fire if Ghidra/FLOSS/DIE/Procmon are installed)
echo ">>> tool capability on THIS environment:"
"$PY" -m certin_vapt.cli list-tools --target-type native | sed 's/^/    /'
run "env4_fulltooling" "$SRC"

echo
echo "===== finding-count comparison (this environment) ====="
printf '%b' "$SUMMARY"
echo "Open out/env*/report/*.html to compare. Re-run inside each VM / account"
echo "for the OS (Win10/Win11) and privilege (admin/non-admin) dimensions."

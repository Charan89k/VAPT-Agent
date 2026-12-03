#!/usr/bin/env bash
# run_all.sh - zero-input autonomous run of everything that needs NO human and NO
# GUI. Probe -> sync -> deterministic phases (1,2,4,5,7,9) -> headless lead miners
# (static_extract, coverage_check) -> research agent IF a key is present -> draft
# report (phase 9) -> EVIDENCE_INDEX.md for the human report-writers.
#
# What it deliberately does NOT do (the two human gates, by design):
#   - GUI screenshots: the 6 guided proof scripts need ModernPaint open on the VM
#     desktop (they block on a keypress). EVIDENCE_INDEX.md lists them to run.
#   - Confirm/submit: findings stay Detected; a human confirms each with a note.
#
#   vm/run_all.sh                     # target modernpaint
#   TARGET=modernpaint vm/run_all.sh
#
# No set -e: a non-zero step is reported, not fatal, so later steps still run.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"; cd "$HERE"
GE="$HERE/vm/guest_exec.sh"
TARGET="${TARGET:-modernpaint}"
PHASES="${PHASES:-1,2,4,5,7,9}"

clean() { grep -v 'CLIXML\|Objs\|progress\|_x000\|post-quantum\|openssh.com\|store now\|may be vulnerable\|may need to be upgraded' || true; }
step() { echo; echo "== $* =="; }

step "[1/7] Probe VM SSH"
if ! probe="$("$GE" 'Write-Output ("VM_OK " + $env:COMPUTERNAME)' 2>&1 | clean | tail -1)"; then
  echo "SSH not reachable. Start the VM and sshd, then rerun." >&2; exit 1
fi
case "$probe" in *VM_OK*) echo "$probe" ;; *) echo "Unexpected probe: $probe" >&2; exit 1 ;; esac

step "[2/7] Sync source"
"$GE" 'New-Item -ItemType Directory -Force -Path C:\vapt-agent | Out-Null' 2>&1 | clean | tail -1
bash "$HERE/vm/sync.sh"

step "[3/7] Deterministic phases ($PHASES)"
"$GE" "python -m orchestrator.orchestrator --target $TARGET --phases $PHASES" 2>&1 | clean

step "[4/7] Headless lead miners (static leads + coverage gaps)"
"$GE" "python -m scripts.static_extract --target $TARGET" 2>&1 | clean
"$GE" "python -m scripts.coverage_check --target $TARGET" 2>&1 | clean

step "[5/7] Research agent (only if ANTHROPIC_API_KEY is present)"
has_key="$("$GE" 'if (Test-Path C:\vapt-agent\.env) { if ((Get-Content C:\vapt-agent\.env -Raw) -match "ANTHROPIC_API_KEY\s*=\s*\S") { "KEY" } else { "NOKEY" } } elseif ($env:ANTHROPIC_API_KEY) { "KEY" } else { "NOKEY" }' 2>&1 | clean | tail -1)"
if [ "$has_key" = "KEY" ]; then
  echo "key present -> running research agent (writes Detected only)"
  "$GE" "python -m agents.research_agent --target $TARGET" 2>&1 | clean
else
  echo "no ANTHROPIC_API_KEY -> skipping research agent. Add it to C:\\vapt-agent\\.env to generate more candidate findings."
fi

step "[6/7] Draft report already written by phase 9; locating it"
"$GE" '$wr="C:\TLI_OFFPST\ModernPaint\11_Final_Report"; if (Test-Path $wr){ Get-ChildItem $wr -Filter *_DRAFT.pdf | %{ Write-Output ("DRAFT "+$_.FullName+" ("+$_.Length+" bytes)") } } else { Write-Output "no draft yet" }' 2>&1 | clean | tail -3

step "[7/7] Evidence index for the report-writers"
"$GE" "python -m scripts.evidence_index --target $TARGET" 2>&1 | clean

step "Findings summary"
"$GE" "python -m scripts.coverage_check --target $TARGET" 2>&1 | clean | tail -4
echo
echo "== Done. Nothing submitted; findings stay Detected. =="
echo "   Human steps left: add the API key (more candidates) + run the 6 GUI proofs"
echo "   for screenshots. See 11_Final_Report\\EVIDENCE_INDEX.md."

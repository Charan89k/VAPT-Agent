#!/usr/bin/env bash
# clean_bootstrap.sh - one command for the mandatory clean-snapshot dry run.
#
# Once SSH is reachable on the grading-clean snapshot, this: (1) probes the VM,
# (2) ensures C:\vapt-agent exists, (3) pushes the source with vm/sync.sh, and
# (4) runs the deterministic pipeline there (phases 1,2,4,5,7,9 - no approval,
# no GUI). It prints the draft report path at the end. Phase 3 (ProcMon) and the
# GUI/stego proofs are human desktop steps and are deliberately NOT run here.
#
#   vm/clean_bootstrap.sh                 # target modernpaint
#   TARGET=modernpaint vm/clean_bootstrap.sh
#
# No set -e on the whole script: a non-zero phase result is reported, not fatal.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"; cd "$HERE"
GE="$HERE/vm/guest_exec.sh"
TARGET="${TARGET:-modernpaint}"
PHASES="${PHASES:-1,2,4,5,7,9}"

clean() { grep -v 'CLIXML\|Objs\|progress\|_x000\|post-quantum\|openssh.com\|store now\|may be vulnerable\|may need to be upgraded' || true; }

echo "== [1/4] Probe VM SSH =="
if ! probe="$("$GE" 'Write-Output ("VM_OK " + $env:COMPUTERNAME)' 2>&1 | clean | tail -1)"; then
  echo "SSH not reachable. Bring the clean snapshot up and ensure sshd is running, then rerun." >&2
  exit 1
fi
case "$probe" in *VM_OK*) echo "$probe" ;; *) echo "Unexpected probe reply: $probe" >&2; exit 1 ;; esac

echo "== [2/4] Ensure C:\\vapt-agent exists =="
"$GE" 'New-Item -ItemType Directory -Force -Path C:\vapt-agent | Out-Null; Write-Output "DIR_OK"' 2>&1 | clean | tail -1

echo "== [3/4] Sync source (vm/sync.sh) =="
bash "$HERE/vm/sync.sh"

echo "== [4/4] Run deterministic pipeline (phases $PHASES) =="
"$GE" "python -m orchestrator.orchestrator --target $TARGET --phases $PHASES" 2>&1 | clean

echo "== Draft report location =="
"$GE" '
$wr = "C:\TLI_OFFPST\ModernPaint\11_Final_Report"
if (Test-Path $wr) { Get-ChildItem $wr -Filter *_DRAFT.pdf | ForEach-Object { Write-Output ("DRAFT " + $_.FullName + " (" + $_.Length + " bytes)") } }
else { Write-Output "no 11_Final_Report yet" }
' 2>&1 | clean | tail -3
echo "== Done. Review the DRAFT PDF; nothing was submitted (human-review gate). =="

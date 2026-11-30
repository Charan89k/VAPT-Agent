#!/usr/bin/env bash
# Push agent source files into the VM at C:\vapt-agent, one file per guest_exec
# call (base64 WriteAllBytes). Reliable where a whole-tarball stream over the
# encoded SSH channel hangs. Never touches the evidence workspace or the exe.
#
#   vm/sync.sh                      # push the standard source set
#   vm/sync.sh broker/x.py a/b.py   # push just these (paths relative to repo root)
# No set -e: one guest reply with a non-zero status must not abort the whole push.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"; cd "$HERE"
GE="$HERE/vm/guest_exec.sh"

clean() { { grep -v 'CLIXML\|Objs\|progress\|_x000' || true; } | tail -1; }

# One tarball for the whole source tree (or just the given files). Chunk its
# base64 into a guest temp file (each chunk a short command, under the Windows
# cmdline limit), decode once, extract with tar.exe, clear read-only once.
tarball="$(mktemp --suffix=.tgz)"; trap 'rm -f "$tarball"' EXIT
if [[ $# -gt 0 ]]; then
  tar czf "$tarball" --exclude='__pycache__' --exclude='*.pyc' "$@"
else
  tar czf "$tarball" \
    --exclude='.env' --exclude='__pycache__' --exclude='*.pyc' --exclude='*.db' \
    --exclude='.venv' --exclude='venv' --exclude='.git' \
    broker orchestrator scoring reports evidence scripts targets \
    config.py db.py schema.sql tools.yaml requirements.txt CLAUDE.md README.md
fi

b64tmp='C:\Windows\Temp\agent_sync.b64'
"$GE" "Remove-Item '$b64tmp' -EA SilentlyContinue" >/dev/null 2>&1
mapfile -t chunks < <(base64 -w0 "$tarball" | fold -w6000)
for c in "${chunks[@]}"; do
  "$GE" "Add-Content -Path '$b64tmp' -Value '$c' -NoNewline" >/dev/null 2>&1
done
"$GE" "
\$tgz = Join-Path \$env:TEMP 'agent_sync.tgz'
[IO.File]::WriteAllBytes(\$tgz, [Convert]::FromBase64String((Get-Content '$b64tmp' -Raw)))
tar -xzf \$tgz -C C:\vapt-agent
Remove-Item \$tgz, '$b64tmp'
Get-ChildItem C:\vapt-agent -Recurse -File | ForEach-Object { \$_.IsReadOnly = \$false }
Write-Output ('SYNC_OK ' + (${#chunks[@]}) + ' chunks')
" 2>&1 | clean

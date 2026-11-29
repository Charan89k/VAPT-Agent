#!/usr/bin/env bash
# Run a PowerShell snippet inside the assessment VM over SSH and print its output
# on the host. This is the reliable command channel the orchestrator/build loop use
# instead of screen-scraping. The snippet comes from $1 or stdin.
#
#   vm/guest_exec.sh 'Get-Service sshd | ft -AutoSize'
#   echo 'python -m orchestrator.orchestrator --target modernpaint --phases 1,2' | vm/guest_exec.sh
#
# The guest session is given the full machine+user PATH (so python, diec, nmap, ...
# all resolve) and starts in C:\vapt-agent. Key-only auth; no password is ever sent.
set -euo pipefail

VM_DIR="${VM_DIR:-$HOME/VMs/modernpaint-testbed}"
GUEST_USER="${GUEST_USER:-chara}"
SSH_PORT="${SSH_PORT:-2222}"
KEY="$VM_DIR/id_ed25519"

snippet="${1:-$(cat)}"
# Prepend PATH reconstruction + working dir; a non-interactive sshd session
# otherwise sees only a thin PATH and the wrong cwd.
prelude='$ProgressPreference="SilentlyContinue"; $env:Path=[Environment]::GetEnvironmentVariable("Path","Machine")+";"+[Environment]::GetEnvironmentVariable("Path","User"); Set-Location C:\vapt-agent; '
# UTF-16LE base64 = PowerShell -EncodedCommand: immune to quoting/escaping.
enc="$(printf '%s' "$prelude$snippet" | iconv -t UTF-16LE | base64 -w0)"

exec ssh -i "$KEY" -p "$SSH_PORT" \
    -o UserKnownHostsFile="$VM_DIR/known_hosts" \
    -o StrictHostKeyChecking=accept-new \
    -o ConnectTimeout=10 -o BatchMode=yes \
    "$GUEST_USER@127.0.0.1" "powershell -NoProfile -EncodedCommand $enc"

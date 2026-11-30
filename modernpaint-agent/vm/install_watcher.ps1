# install_watcher.ps1 - one-time setup for the in-session capture watcher.
# Adds a hidden launcher to the user's Startup (so the watcher auto-starts at
# every login) and drops the same launcher on the Desktop so you can activate it
# NOW without a reboot. Also creates the capture queue dirs. Idempotent.
#
#   python side of the pipeline is scripts/enqueue_capture.py (SSH-safe);
#   the watcher it starts is scripts/capture_watcher.ps1 (must run in the session).
$agent   = "C:\vapt-agent"
$watcher = "$agent\scripts\capture_watcher.ps1"
$startup = [Environment]::GetFolderPath("Startup")
$desktop = [Environment]::GetFolderPath("Desktop")
$queue   = "C:\TLI_OFFPST\ModernPaint\09_POC_Screenshots\_queue"

if (-not (Test-Path $watcher)) { Write-Output "ERROR: $watcher not found (sync the repo first)."; exit 1 }
New-Item -ItemType Directory -Force -Path "$queue\_done" | Out-Null

# Hidden launcher: start the watcher minimized/hidden so it sits in the session.
$launcher = "@echo off`r`nstart """" powershell -ExecutionPolicy Bypass -WindowStyle Hidden -File ""$watcher"""
Set-Content "$startup\vapt_capture_watcher.cmd" $launcher -Encoding ASCII
Copy-Item "$startup\vapt_capture_watcher.cmd" "$desktop\Start VAPT capture watcher.cmd" -Force

Write-Output "Installed. Auto-starts at next login."
Write-Output "To activate NOW without a reboot: double-click 'Start VAPT capture watcher' on the Desktop."
Write-Output "Queue: $queue   (enqueue with: python -m scripts.enqueue_capture <finding_id> --note ... )"

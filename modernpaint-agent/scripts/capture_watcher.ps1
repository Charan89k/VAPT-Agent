# capture_watcher.ps1 - runs IN the user's desktop session (via Startup) and
# fulfils queued screenshot requests with the existing evidence.screenshot tool
# (timestamp + evidence DB row). SSH can't grab the screen (Windows session 0),
# so this must run from the desktop: install_watcher.ps1 adds it to Startup and
# gives a desktop launcher to activate it now without a reboot.
#
# Queue protocol: scripts/enqueue_capture.py drops <ts>.req files into
#   C:\TLI_OFFPST\ModernPaint\09_POC_Screenshots\_queue
# each 3 lines: finding_id / note / delay. This loops, runs the capture for each,
# and moves the .req into _done\ with a .log. A _heartbeat.txt (with the session
# id) proves it's alive and in a real session (id > 0).
$ErrorActionPreference = "Continue"
$agent = "C:\vapt-agent"
$queue = "C:\TLI_OFFPST\ModernPaint\09_POC_Screenshots\_queue"
$done  = "$queue\_done"
New-Item -ItemType Directory -Force -Path $queue, $done | Out-Null
$sid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId

while ($true) {
    Get-ChildItem $queue -Filter *.req -ErrorAction SilentlyContinue | ForEach-Object {
        $req   = Get-Content $_.FullName
        $fid   = $req[0]
        $note  = if ($req.Count -gt 1) { $req[1] } else { "" }
        $delay = if ($req.Count -gt 2 -and $req[2]) { $req[2] } else { "5" }
        Push-Location $agent
        & python -m evidence.screenshot $fid --delay $delay --note $note 2>&1 |
            Set-Content "$done\$($_.BaseName).log"
        Pop-Location
        Move-Item $_.FullName "$done\$($_.Name)" -Force
    }
    "watcher up $(Get-Date -Format s) session $sid" | Set-Content "$queue\_heartbeat.txt"
    Start-Sleep -Seconds 2
}

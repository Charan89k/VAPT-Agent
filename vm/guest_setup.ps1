<#
.SYNOPSIS
    One-time setup INSIDE the Windows assessment VM. Run it from the MPPAYLOAD CD
    that vm/vm.sh attaches:

        powershell -ExecutionPolicy Bypass -File D:\guest_setup.ps1

    (D: is whatever letter the MPPAYLOAD CD got; the script finds it itself.)

    1. Copies ModernPaint.exe to C:\Program Files\ModernPaint\ and refuses to continue unless its
       SHA-256 matches the hash recorded on the Linux host (no tampered copy).
    2. Marks that copy read-only (the agent must never modify the exe).
    3. Copies the agent to C:\vapt-agent (never overwrites an existing .env).
    4. Runs scripts\setup_workspace.ps1 to create the 12 evidence folders + baseline.
#>
$ErrorActionPreference = "Stop"

# Program Files, not C:\: a new folder at the root of C: inherits "Authenticated
# Users: Modify", which made our own lab setup look like an app vulnerability.
$AppDir   = "C:\Program Files\ModernPaint"
$ExePath  = Join-Path $AppDir "ModernPaint.exe"
$AgentDir = "C:\vapt-agent"

$vol = Get-Volume -FileSystemLabel "MPPAYLOAD" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $vol) { Write-Error "MPPAYLOAD CD not found. Is the payload CD attached? (vm/vm.sh payload)"; exit 1 }
$src = "$($vol.DriveLetter):\"

$expected = (Get-Content (Join-Path $src "MODERNPAINT.SHA256") -Raw).Trim()

New-Item -ItemType Directory -Path $AppDir -Force | Out-Null
if (Test-Path $ExePath) {
    $existing = (Get-FileHash $ExePath -Algorithm SHA256).Hash
    if ($existing -ne $expected) {
        Write-Error "Existing $ExePath hash $existing != host hash $expected. Not overwriting; investigate first."
        exit 1
    }
} else {
    Copy-Item (Join-Path $src "ModernPaint.exe") $ExePath
}
$actual = (Get-FileHash $ExePath -Algorithm SHA256).Hash
if ($actual -ne $expected) { Write-Error "Hash mismatch: got $actual, host recorded $expected"; exit 1 }
Set-ItemProperty $ExePath -Name IsReadOnly -Value $true
Write-Host "ModernPaint.exe in place, SHA-256 verified: $actual"

# /E copies everything, /XF .env keeps any real .env in place, no /MIR so nothing is deleted.
robocopy (Join-Path $src "agent") $AgentDir /E /XF .env /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { Write-Error "robocopy failed ($LASTEXITCODE)"; exit 1 }
Write-Host "Agent copied to $AgentDir"

& powershell -ExecutionPolicy Bypass -File (Join-Path $AgentDir "scripts\setup_workspace.ps1") -ExePath $ExePath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Next (inside this VM), elevated: $AgentDir\vm\install_tools.ps1 (see $AgentDir\README.md),"
Write-Host "then shut down and take the clean snapshot from the Linux host: vm/vm.sh snapshot"

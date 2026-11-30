<#
.SYNOPSIS
    Creates the fixed TLI OFFPST evidence workspace for the ModernPaint assessment
    and records the baseline test-environment facts the handbook requires
    (Section 3.1 of the TLI handbook).

.USAGE
    Run this FIRST, on the Windows assessment VM, before any tool is invoked.
    powershell -ExecutionPolicy Bypass -File setup_workspace.ps1 -ExePath "C:\path\to\ModernPaint.exe"
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$ExePath,

    [string]$WorkspaceRoot = "C:\TLI_OFFPST\ModernPaint"
)

$folders = @(
    "01_Testbed_Preparation",
    "02_Application_Discovery",
    "03_Static_Analysis",
    "04_Dynamic_Analysis",
    "05_Windows_Security",
    "06_Network_Analysis",
    "07_Dependency_Analysis",
    "08_Vulnerability_Findings",
    "09_POC_Screenshots",
    "10_Tool_Outputs",
    "11_Final_Report",
    "12_PDF_Submission"
)

Write-Host "Creating evidence workspace at $WorkspaceRoot ..."
New-Item -ItemType Directory -Path $WorkspaceRoot -Force | Out-Null
foreach ($f in $folders) {
    New-Item -ItemType Directory -Path (Join-Path $WorkspaceRoot $f) -Force | Out-Null
}

if (-not (Test-Path $ExePath)) {
    Write-Error "ExePath '$ExePath' does not exist. Aborting before recording a false baseline."
    exit 1
}

Write-Host "Recording baseline test-environment facts (handbook Section 3.1)..."

$hash = Get-FileHash -Path $ExePath -Algorithm SHA256
$item = Get-Item $ExePath
$osInfo = Get-CimInstance Win32_OperatingSystem

$baseline = [ordered]@{
    assessment_workstation = $env:COMPUTERNAME
    windows_edition         = "$($osInfo.Caption) (Build $($osInfo.BuildNumber))"
    application             = "Modern Paint"
    executable_path         = $ExePath
    application_version     = $item.VersionInfo.FileVersion
    executable_sha256       = $hash.Hash
    test_date_time          = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss zzz")
    application_status      = "Not yet launched"
    network_status          = "Unverified - check before testing"
}

$baseline | ConvertTo-Json | Out-File -FilePath (Join-Path $WorkspaceRoot "01_Testbed_Preparation\baseline.json") -Encoding utf8

Write-Host "Done. Baseline recorded at 01_Testbed_Preparation\baseline.json"
Write-Host "SHA-256: $($hash.Hash)"
Write-Host ""
Write-Host "Next step: launch ModernPaint.exe manually once, confirm it starts cleanly,"
Write-Host "and update 'application_status' and 'network_status' in baseline.json before"
Write-Host "running any automated phase."

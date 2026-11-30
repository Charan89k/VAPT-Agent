<#
.SYNOPSIS
    Enables OpenSSH Server in the assessment VM for key-only login from the Linux
    host, so the orchestrator can be driven over SSH instead of screen-scraping.
    Run ELEVATED:

        Start-Process powershell -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File C:\vapt-agent\vm\ssh_setup.ps1'

    The host public key is read from the MPPAYLOAD CD (host_key.pub). Password
    auth is left disabled: only this key can log in. Default shell = PowerShell.
#>
$ErrorActionPreference = "Stop"

# Win32-OpenSSH from GitHub, not Add-WindowsCapability: the Windows Update feature
# install stalls on this VM. Pinned by SHA-256.
$Url = "https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64.zip"
$Sha = "B67FF8BECD203502190EC42AC7787C24C2CD3325ED7700485FE7A1C83D2A7957"
$InstallDir = "$env:ProgramFiles\OpenSSH"
if (-not (Test-Path "$InstallDir\sshd.exe")) {
    $zip = Join-Path $env:TEMP "OpenSSH-Win64.zip"
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest $Url -OutFile $zip -UseBasicParsing
    $got = (Get-FileHash $zip -Algorithm SHA256).Hash
    if ($got -ne $Sha) { throw "OpenSSH SHA-256 $got != pinned $Sha" }
    $tmp = Join-Path $env:TEMP "openssh_x"; Expand-Archive $zip $tmp -Force
    New-Item -ItemType Directory $InstallDir -Force | Out-Null
    Copy-Item "$tmp\OpenSSH-Win64\*" $InstallDir -Force; Remove-Item $zip,$tmp -Recurse -Force
}
& "$InstallDir\install-sshd.ps1"
# Make the OpenSSH tools reachable by name.
$mp = [Environment]::GetEnvironmentVariable("Path","Machine")
if ($mp -notlike "*$InstallDir*") { [Environment]::SetEnvironmentVariable("Path", "$mp;$InstallDir", "Machine") }

Set-Service sshd -StartupType Automatic
Set-Service ssh-agent -StartupType Automatic

# Default shell PowerShell so `ssh host "<cmd>"` runs in PS, not cmd.
New-Item -Path "HKLM:\SOFTWARE\OpenSSH" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
    -Value "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force | Out-Null

if (-not (Get-NetFirewallRule -Name sshd -EA SilentlyContinue)) {
    New-NetFirewallRule -Name sshd -DisplayName "OpenSSH Server (sshd)" -Enabled True `
        -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
}

# First start generates host keys + C:\ProgramData\ssh\sshd_config.
Start-Service sshd

# Admin users authenticate via this file, not the per-user one.
$vol = (Get-Volume -FileSystemLabel MPPAYLOAD -EA Stop).DriveLetter
$pub = Get-Content "${vol}:\host_key.pub" -Raw
$akf = "C:\ProgramData\ssh\administrators_authorized_keys"
Set-Content $akf $pub -Encoding ascii
# Required ACL: only Administrators + SYSTEM, else sshd ignores the file.
icacls $akf /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F" | Out-Null

# Password auth off: key-only. (PubkeyAuthentication is on by default.)
$cfg = "C:\ProgramData\ssh\sshd_config"
if (Test-Path $cfg) {
    (Get-Content $cfg) -replace '^#?PasswordAuthentication.*','PasswordAuthentication no' | Set-Content $cfg
}

Restart-Service sshd
Start-Sleep 2
Get-Service sshd | Format-Table Name,Status,StartType -AutoSize
Write-Host "sshd up. Host logs in with: ssh -i <key> $env:USERNAME@<guest> (key-only)."

<#
.SYNOPSIS
    Installs the VAPT toolchain inside the Windows assessment VM and puts every
    binary tools.yaml calls on the user PATH. Run ELEVATED (one UAC prompt):

        Start-Process powershell -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File C:\vapt-agent\vm\install_tools.ps1'

    Sources: winget (microsoft/winget-pkgs) for most tools; Ghidra and OWASP
    Dependency-Check are not in winget, so their official GitHub release zips are
    downloaded and refused unless the SHA-256 matches the pinned value below.
    Log: C:\TLI_OFFPST\ModernPaint\01_Testbed_Preparation\tool_install.log (evidence).
#>
$ErrorActionPreference = "Continue"
$LogDir = "C:\TLI_OFFPST\ModernPaint\01_Testbed_Preparation"
New-Item -ItemType Directory $LogDir -Force | Out-Null
Start-Transcript -Path (Join-Path $LogDir "tool_install.log") -Append | Out-Null

$Winget = @(
    "Python.Python.3.13",
    "horsicq.DIE-engine",                  # diec.exe
    "EclipseAdoptium.Temurin.21.JDK",      # Java for Ghidra + Dependency-Check
    "Microsoft.DotNet.SDK.8",              # for ilspycmd
    "WiresharkFoundation.Wireshark",       # tshark (capture also needs Npcap, installed by hand)
    "Insecure.Nmap"
)
$Zips = @(
    @{ Name = "Ghidra"; Dest = "C:\Tools\ghidra";
       Url = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip";
       Sha = "2C2CD776DB3C1F6A097BA418922378AC3649CADD5E844A6F5F088AE628A7BE67" },
    @{ Name = "Dependency-Check"; Dest = "C:\Tools\dependency-check";
       Url = "https://github.com/dependency-check/DependencyCheck/releases/download/v13.0.0/dependency-check-13.0.0-release.zip";
       Sha = "44D920D1EC03E948DF862A253F0912782A31B9BEEE8A7C8895B9CB95760176ED" }
)
# Sysinternals zips live at unversioned URLs Microsoft overwrites, so winget's pinned
# hash goes stale (it refused Microsoft.Sysinternals.Suite). Trust = valid Microsoft
# Authenticode signature on each exe instead of a fixed hash.
$Sysinternals = @("ProcessMonitor", "AccessChk")
$SysDir = "C:\Tools\sysinternals"
# binary tools.yaml invokes -> where to look for it
$Needed = [ordered]@{
    "python.exe"            = @("$env:LOCALAPPDATA\Programs\Python", "$env:ProgramFiles\Python313")
    "diec.exe"              = @("$env:LOCALAPPDATA\Microsoft\WinGet")
    "Procmon.exe"           = @($SysDir)
    "accesschk64.exe"       = @($SysDir)
    "ilspycmd.exe"          = @("$env:USERPROFILE\.dotnet\tools")
    "analyzeHeadless.bat"   = @("C:\Tools\ghidra")
    "dependency-check.bat"  = @("C:\Tools\dependency-check")
    "tshark.exe"            = @("$env:ProgramFiles\Wireshark")
    "nmap.exe"              = @("${env:ProgramFiles(x86)}\Nmap", "$env:ProgramFiles\Nmap")
}

foreach ($id in $Winget) {
    Write-Host "== winget $id"
    winget install --id $id -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
    # -1978335189 = already installed / no newer version: fine
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) { Write-Warning "$id exited $LASTEXITCODE" }
}

foreach ($z in $Zips) {
    if (Test-Path $z.Dest) { Write-Host "== $($z.Name) already at $($z.Dest)"; continue }
    Write-Host "== download $($z.Name)"
    $zip = Join-Path $env:TEMP ([IO.Path]::GetFileName($z.Url))
    $ProgressPreference = "SilentlyContinue"   # progress bar makes IWR ~10x slower
    Invoke-WebRequest $z.Url -OutFile $zip -UseBasicParsing
    $got = (Get-FileHash $zip -Algorithm SHA256).Hash
    if ($got -ne $z.Sha) { Write-Warning "$($z.Name) SHA-256 $got != pinned $($z.Sha); NOT installed"; Remove-Item $zip; continue }
    Expand-Archive $zip -DestinationPath $z.Dest -Force
    Remove-Item $zip
}

foreach ($tool in $Sysinternals) {
    Write-Host "== sysinternals $tool"
    $zip = Join-Path $env:TEMP "$tool.zip"; $tmp = Join-Path $env:TEMP "si_$tool"
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest "https://download.sysinternals.com/files/$tool.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive $zip -DestinationPath $tmp -Force; Remove-Item $zip
    $bad = Get-ChildItem $tmp -Filter *.exe | Where-Object {
        $s = Get-AuthenticodeSignature $_.FullName
        $s.Status -ne "Valid" -or $s.SignerCertificate.Subject -notmatch "O=Microsoft Corporation"
    }
    if ($bad) { Write-Warning "$tool NOT installed: bad signature on $($bad.Name -join ', ')"; Remove-Item $tmp -Recurse; continue }
    New-Item -ItemType Directory $SysDir -Force | Out-Null
    Copy-Item "$tmp\*" $SysDir -Force; Remove-Item $tmp -Recurse
    Write-Host "  signature valid (Microsoft Corporation)"
}

# Make tools installed in this run visible to this process.
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    Write-Host "== dotnet tool ilspycmd"
    # 9.1.0.7988 is the last ilspycmd built for net8.0; 10.x needs the .NET 10 SDK.
    dotnet tool install -g ilspycmd --version 9.1.0.7988 2>&1 | Out-Host
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User") -split ";" | Where-Object { $_ }
$report = foreach ($bin in $Needed.Keys) {
    $hit = Get-Command $bin -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*WindowsApps*" } | Select-Object -First 1 -ExpandProperty Source
    if (-not $hit) {
        $hit = $Needed[$bin] | Where-Object { Test-Path $_ } |
            ForEach-Object { Get-ChildItem $_ -Recurse -Filter $bin -File -ErrorAction SilentlyContinue } |
            Select-Object -First 1 -ExpandProperty FullName
        if ($hit -and ($userPath -notcontains (Split-Path $hit))) { $userPath += Split-Path $hit }
    }
    [pscustomobject]@{ Binary = $bin; Status = $(if ($hit) { "OK" } else { "MISSING" }); Path = $hit }
}
[Environment]::SetEnvironmentVariable("Path", ($userPath -join ";"), "User")
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + ($userPath -join ";")

$py = Get-Command python.exe -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*WindowsApps*" } | Select-Object -First 1
if ($py) {
    Write-Host "== pip install agent requirements"
    & $py.Source -m pip install --disable-pip-version-check -q -r C:\vapt-agent\requirements.txt
}

Write-Host ""
$report | Format-Table -AutoSize | Out-Host
Write-Host "Not installed here (by design): Npcap. tshark/nmap capture needs it; install by hand only if Phase 6 needs capture."
Write-Host "Open a NEW PowerShell window to pick up the updated PATH."
Stop-Transcript | Out-Null

# build_marker.ps1 - compile the benign DLL-hijack marker in the VM and stage it.
#
# Run inside the assessment VM (execution-policy safe: invoke the body inline via
# vm/guest_exec.sh, which uses -EncodedCommand). Produces a single x64 DLL whose
# only action on load is to write one timestamped proof text file (see
# dllhijack_marker.c). It STAGES the DLL - it never plants it into the live
# runtime dir. Planting + relaunch is the human desktop step (scripts/proof_dll_hijack.py).
#
#   powershell -NoProfile -File build_marker.ps1                 # UxTheme.dll, default proof dir
#   powershell -NoProfile -File build_marker.ps1 -DllName WindowsCodecs.dll
#
# Gate: benign PoC only. The compiled DLL writes a text file and nothing else.

[CmdletBinding()]
param(
    # One of the 26 system DLL names ModernPaint searches for in its writable
    # runtime dir. UxTheme.dll is loaded by virtually every GUI process, so it is
    # the most reliable plant target.
    [string]$DllName = "UxTheme.dll",
    [string]$ProofDir = "C:\TLI_OFFPST\ModernPaint\08_Vulnerability_Findings\dll_hijack_proof",
    [string]$StageDir = "C:\TLI_OFFPST\ModernPaint\08_Vulnerability_Findings\dll_hijack_staged"
)

$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "dllhijack_marker.c"
if (-not (Test-Path $src)) {
    # When synced into the VM the source lands under C:\vapt-agent\vm\marker_dll.
    $src = "C:\vapt-agent\vm\marker_dll\dllhijack_marker.c"
}
if (-not (Test-Path $src)) { throw "marker source not found: $src" }

# Refresh PATH (a non-interactive session or a fresh winget install may not have
# the WinLibs bin dir yet) and locate gcc.
$env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" +
            [Environment]::GetEnvironmentVariable("Path","User")
$gcc = Get-Command gcc -ErrorAction SilentlyContinue
if (-not $gcc) {
    $found = Get-ChildItem "C:\Users\$env:USERNAME\AppData\Local\Microsoft\WinGet\Packages" -Recurse -Filter gcc.exe -ErrorAction SilentlyContinue |
             Select-Object -First 1
    if (-not $found) { $found = Get-ChildItem "C:\" -Recurse -Filter gcc.exe -ErrorAction SilentlyContinue -Depth 6 | Select-Object -First 1 }
    if (-not $found) { throw "gcc not found. Install it: winget install --id BrechtSanders.WinLibs.POSIX.UCRT --silent" }
    $gcc = $found
    $env:Path = (Split-Path $gcc.FullName) + ";" + $env:Path
}

New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
$out = Join-Path $StageDir $DllName

# -DPROOF_DIR must reach the preprocessor as a C string literal with escaped
# backslashes. Build it carefully so each '\' survives into the compiled binary.
$proofEsc = $ProofDir -replace '\\', '\\'
$defArg = '-DPROOF_DIR="\"' + $proofEsc + '\""'

$gccExe = $gcc.Source; if (-not $gccExe) { $gccExe = $gcc.FullName }
Write-Output ("gcc: " + $gccExe)
& $gccExe -shared -O2 -s -o $out $src $defArg -luser32
if ($LASTEXITCODE -ne 0) { throw "gcc failed (exit $LASTEXITCODE)" }

New-Item -ItemType Directory -Force -Path $ProofDir | Out-Null

$fi = Get-Item $out
$sha = (Get-FileHash $out -Algorithm SHA256).Hash
Write-Output "MARKER_BUILT_OK"
Write-Output ("staged_dll : " + $out)
Write-Output ("size_bytes : " + $fi.Length)
Write-Output ("sha256     : " + $sha)
Write-Output ("proof_dir  : " + $ProofDir)
Write-Output ("plant_into : the app's writable runtime subdir, e.g. C:\Users\$env:USERNAME\AppData\Local\ModernPaint\runtime\<hash>\" + $DllName)
Write-Output "NOTE: staged only - NOT planted. Planting + relaunch is the human desktop step."

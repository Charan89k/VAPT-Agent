# VAPT Agent — tool setup status (this machine)

Set up on 2026-11-30. All Windows-native scan tools are installed and resolve on the
**user PATH**. Open a **fresh** PowerShell before running the agent so PATH is current.

## Installed & verified (on PATH)

| Tool | Binary (tools.yaml) | Location | For |
|---|---|---|---|
| Detect It Easy 4.0.0 | `diec.exe` | `C:\vapt-agent\tools\die` | Phase 2 static (format/runtime/packing) |
| FLOSS 3.2.0 | `floss.exe` | `C:\vapt-agent\tools\floss` | Phase 2 strings (deobfuscated) |
| radare2 6.2.6 | `r2.exe` / `radare2.exe` | `...\tools\radare2\radare2-6.2.6-w64\bin` | Phase 2 native static |
| Ghidra 12.2 | `analyzeHeadless.bat` | `...\tools\ghidra\ghidra_12.2_PUBLIC\support` | Phase 2 native deep static |
| Sysinternals AccessChk | `accesschk64.exe` | `C:\vapt-agent\tools\sysinternals` | Phase 4 Windows security (ACLs) |
| Sysinternals ProcMon | `Procmon.exe` | `C:\vapt-agent\tools\sysinternals` | Phase 3 dynamic / DLL-search |
| DLLSpy | `DLLSpy.exe` | `C:\vapt-agent\tools\bin` | DLL-hijack scan |
| Robber 2.0 | `Robber.exe` | `C:\vapt-agent\tools\bin` | DLL-hijack candidates |
| OWASP Dependency-Check 12.1.0 | `dependency-check.bat` | `...\tools\depcheck\dependency-check\bin` | Phase 7 dependency |
| exiftool 13.64 | `exiftool.exe` | `%LOCALAPPDATA%\Programs\ExifTool` | Metadata leakage |
| OpenJDK 21 LTS | `java.exe` | `C:\Program Files\Microsoft\jdk-21...` | Ghidra / Dependency-Check / StegExpose |
| zsteg 0.2.14 | `zsteg.bat` | `C:\Ruby33-x64\bin` | PNG/BMP LSB steganalysis |
| StegExpose | `StegExpose.jar` | `C:\vapt-agent\tools\stegexpose` | Batch LSB steganalysis |

`sigcheck` in tools.yaml uses PowerShell `Get-AuthenticodeSignature` — no binary needed.

## WSL + stegseek — DONE

WSL2 can't run here (virtualization is off in firmware), so we use **WSL1**, which required
enabling the "Windows Subsystem for Linux" optional component + a reboot.
- Modern WSL engine **3.0.5** installed; default version set to **1**.
- Distro **`vapt`** imported as **WSL1** from `C:\WSL\noble-wsl-amd64.wsl` (Ubuntu 24.04.5).
- Inside `vapt`: **stegseek 0.6** (`/usr/local/bin/stegseek`) + **binwalk** (`/usr/bin/binwalk`).
  Verified: `wsl -d vapt stegseek` runs (what `tools.yaml` calls).
- `stegdetect` is not in Ubuntu 24.04 repos (optional; the broker fails cleanly if ever selected).
- `aletheia` (ML steganalysis) not installed — heavy; add later only if actually needed.

Staged installers remain in `C:\WSL` (rootfs + stegseek .deb) if the distro is ever rebuilt:
`wsl --import vapt C:\WSL\vapt C:\WSL\noble-wsl-amd64.wsl --version 1`

## Not installed on purpose

- **nmap / tshark (Wireshark)** — network-scope. The broker refuses them while
  `authorised_testbed_ips` is empty in `targets\modernpaint.yaml`. Leave empty unless a
  network test is actually authorised.
- **ilspycmd / de4dot** — .NET-only tools. ModernPaint's runtime is unknown until Phase 1-2
  recon. Install only if recon shows `.NET` (`dotnet tool install -g ilspycmd`).

## Reminder
`C:\vapt-agent\.env` still needs your `ANTHROPIC_API_KEY` for the agentic flow
(research / validation / reporting). The deterministic scan (phases 1,2,4,5,7,9) needs no key.

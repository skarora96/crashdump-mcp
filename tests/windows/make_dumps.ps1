<#
.SYNOPSIS
  Builds the crash samples with MSVC, runs each one, and collects a Windows
  minidump of every crash, for testing crashdump-mcp against real cdb output.

.DESCRIPTION
  Run this from an elevated "Developer PowerShell for VS" (so cl.exe is on PATH
  and you are Administrator). It changes these settings while it runs and puts
  them back at the end, even if it fails:
    - HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\<sample>.exe
      (one key per sample, so Windows Error Reporting writes a minidump)
    - HKCU\Software\Microsoft\Windows\Windows Error Reporting\DontShowUI
      (set to 1 so no "has stopped working" dialog blocks the run)
  It runs only the sample programs it just built from this repository.

.EXAMPLE
  python -m pip install -e ".[test]"
  .\tests\windows\make_dumps.ps1
  $env:CRASHDUMP_MCP_WINDOWS_DUMPS = "$PWD\windows-dumps"
  python -m pytest tests\test_windows_real.py -v
#>
param(
    [string]$OutDir = (Join-Path (Get-Location) "windows-dumps")
)
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this from an elevated (Administrator) Developer PowerShell." }
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    throw "cl.exe not found. Open 'Developer PowerShell for VS' (or 'x64 Native Tools Command Prompt') and run again."
}

# The samples must be 64-bit: the default Developer PowerShell builds 32-bit (x86) programs.
# cl.exe prints its banner on stderr, which Windows PowerShell treats as an error under "Stop".
$ErrorActionPreference = "Continue"
$clBanner = (& cl.exe 2>&1 | Out-String)
$ErrorActionPreference = "Stop"
if ($clBanner -notmatch 'for x64') {
    throw ("cl.exe here builds 32-bit programs. Switch this window to 64-bit and run again:`n" +
           "  & `"`$env:VSINSTALLDIR\Common7\Tools\Launch-VsDevShell.ps1`" -Arch amd64 -HostArch amd64 -SkipAutomaticLocation")
}

# cdb is preferred: it writes the dump at the crash, with no reliance on WER.
$cdb = $env:CRASHDUMP_MCP_CDB
if (-not $cdb) { $c = Get-Command cdb.exe -ErrorAction SilentlyContinue; if ($c) { $cdb = $c.Source } }
if (-not $cdb) {
    $cdb = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\cdb.exe",
        "$env:ProgramFiles\Windows Kits\10\Debuggers\x64\cdb.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if ($cdb) { Write-Host "Using cdb: $cdb" }
else {
    Write-Warning "cdb.exe not found, falling back to Windows Error Reporting. The tests need cdb anyway: install 'Debugging Tools for Windows' from the Windows SDK."
    $wer = Get-Service WerSvc -ErrorAction SilentlyContinue
    if ($wer -and $wer.StartType -eq 'Disabled') { Write-Warning "The Windows Error Reporting service (WerSvc) is disabled, so WER will write no dumps." }
}

$repoTests = Split-Path -Parent $PSScriptRoot
$samples = @(
    @{ Name = "null_deref";     Src = "$repoTests\samples\null_deref.c" },
    @{ Name = "assert_fail";    Src = "$repoTests\samples\assert_fail.c" },
    @{ Name = "double_free";    Src = "$repoTests\samples\double_free.c" },
    @{ Name = "stack_overflow"; Src = "$repoTests\samples\stack_overflow.c" },
    @{ Name = "uncaught";       Src = "$repoTests\samples\uncaught.cpp" },
    @{ Name = "div_zero";       Src = "$repoTests\samples\div_zero.c" },
    @{ Name = "threads";        Src = "$repoTests\samples\threads.cpp" },
    @{ Name = "gs_overrun";     Src = "$PSScriptRoot\gs_overrun.c" }
)

$bin = Join-Path $OutDir "bin"
$dumps = Join-Path $OutDir "dumps"
New-Item -ItemType Directory -Force -Path $bin, $dumps | Out-Null

$werKey = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps"
$uiKey = "HKCU:\Software\Microsoft\Windows\Windows Error Reporting"
$createdKeys = @()
$oldUi = (Get-ItemProperty -Path $uiKey -Name DontShowUI -ErrorAction SilentlyContinue).DontShowUI

try {
    if (-not (Test-Path $uiKey)) { New-Item -Path $uiKey -Force | Out-Null }
    Set-ItemProperty -Path $uiKey -Name DontShowUI -Value 1 -Type DWord
    if (-not (Test-Path $werKey)) { New-Item -Path $werKey -Force | Out-Null }

    foreach ($s in $samples) {
        $name = $s.Name
        Write-Host "== $name"
        $exe = Join-Path $bin "$name.exe"
        & cl.exe /nologo /Zi /Od /EHsc /MD /GS /D_CRT_SECURE_NO_WARNINGS $s.Src `
            "/Fe:$exe" "/Fd:$bin\$name.pdb" "/Fo:$bin\$name.obj" /link /DEBUG | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Build failed for $name" }

        $folder = Join-Path $dumps $name
        Remove-Item -Recurse -Force $folder -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        $key = Join-Path $werKey "$name.exe"
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null; $createdKeys += $key }
        Set-ItemProperty -Path $key -Name DumpFolder -Value $folder -Type ExpandString
        Set-ItemProperty -Path $key -Name DumpType -Value 1 -Type DWord   # 1 = minidump
        Set-ItemProperty -Path $key -Name DumpCount -Value 1 -Type DWord

        $target = Join-Path $dumps "$name.dmp"
        Remove-Item -Force $target -ErrorAction SilentlyContinue
        $dmp = $null
        if ($cdb) {
            # Run the sample under cdb and write the dump at the crash itself.
            # This does not depend on Windows Error Reporting.
            $dp = $target -replace '\\', '/'
            # Quote the path only when it has a space, so the nested quotes stay simple.
            if ($dp -match ' ') { $dumpCmd = '.dump /ma /o \"' + $dp + '\";q' } else { $dumpCmd = '.dump /ma /o ' + $dp + ';q' }
            # -c2 too: a /GS or abort() fast-fail (c0000409) reaches the debugger only as a second-chance event.
            $script = @(
                ('sxe -c "{0}" -c2 "{0}" av' -f $dumpCmd),
                ('sxe -c "{0}" -c2 "{0}" sov' -f $dumpCmd),
                ('sxe -c "{0}" -c2 "{0}" dz' -f $dumpCmd),
                ('sxe -c "{0}" -c2 "{0}" c0000409' -f $dumpCmd),
                ('sxe -c "{0}" -c2 "{0}" c0000374' -f $dumpCmd),
                ('sxd -c2 "{0}" eh' -f $dumpCmd),
                'sxi bpe',
                'sxi wos',
                'sxe -c "q" epr',
                'g'
            )
            # If cdb ever stops at a prompt, it reads "q" here and quits instead of waiting.
            $quitFile = Join-Path $folder "cdb_input.txt"
            Set-Content -Path $quitFile -Value "q" -Encoding Ascii
            $cf = Join-Path $folder "cdb_script.txt"
            Set-Content -Path $cf -Value $script -Encoding Ascii
            $p = Start-Process -FilePath $cdb -ArgumentList @("-hd", "-cf", "`"$cf`"", "`"$exe`"") -PassThru -NoNewWindow `
                -RedirectStandardOutput (Join-Path $folder "cdb.log") -RedirectStandardError (Join-Path $folder "cdb.err") `
                -RedirectStandardInput $quitFile
            $null = $p.Handle   # keeps ExitCode readable after the process ends
            if (-not $p.WaitForExit(60000)) { $p.Kill(); Write-Warning "$name did not finish under cdb in 60 s" }
            if (Test-Path $target) { $dmp = Get-Item $target }
        } else {
            $p = Start-Process -FilePath $exe -PassThru -NoNewWindow -RedirectStandardError (Join-Path $folder "stderr.txt")
            $null = $p.Handle   # keeps ExitCode readable after the process ends
            if (-not $p.WaitForExit(60000)) { $p.Kill(); Write-Warning "$name did not exit in 60 s" }
            # WER writes the dump a moment after the process ends.
            for ($i = 0; $i -lt 60 -and -not $dmp; $i++) {
                Start-Sleep -Milliseconds 500
                $dmp = Get-ChildItem -Path $folder -Filter *.dmp -ErrorAction SilentlyContinue | Select-Object -First 1
            }
            if ($dmp) { Move-Item -Force $dmp.FullName $target; $dmp = Get-Item $target }
        }
        if ($dmp) {
            Write-Host "   dump: $target"
        } else {
            $code = if ($null -ne $p.ExitCode) { "0x{0:X8}" -f $p.ExitCode } else { "unknown" }
            Write-Warning "   no dump for $name (exit code $code). Logs are in $folder"
        }
    }
}
finally {
    foreach ($k in $createdKeys) { Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue }
    if ($null -eq $oldUi) {
        Remove-ItemProperty -Path $uiKey -Name DontShowUI -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -Path $uiKey -Name DontShowUI -Value $oldUi -Type DWord
    }
    Write-Host "Settings restored."
}

Write-Host ""
Write-Host "Next:"
Write-Host "  python -m pip install -e `".[test]`""
Write-Host "  `$env:CRASHDUMP_MCP_WINDOWS_DUMPS = `"$OutDir`""
Write-Host "  python -m pytest tests\test_windows_real.py -v"

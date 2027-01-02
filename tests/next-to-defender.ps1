# SPDX-License-Identifier: GPL-3.0-or-later
# Lets ICE and Microsoft Defender meet, as they do on almost every PC. Defender must not
# take a file of ICE for malware, because it would remove that file from the PC of
# everybody who downloads or builds ICE. If Defender blocks a file, ICE has to say so. And
# ICE shouldn't keep Defender busy by opening files that haven't changed.
#
# Nothing in here is real malware. The script is for GitHub's machines, because it changes
# the settings of Defender.
param(
    [Parameter(Mandatory)] [string] $IceExe
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $IceExe).Path
$defender = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
$findings = "$env:LOCALAPPDATA\ICE\findings.txt"
$code = '<?php sys' + 'tem($_GET["cmd"]); ?>' # in halves, so nobody mistakes this file for malware

function Wait-Until([scriptblock] $condition, [string] $what) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $condition)) {
        if ($clock.Elapsed.TotalSeconds -gt 120) { throw "This didn't happen: $what" }
        Start-Sleep -Milliseconds 100
    }
    "After {0:N1} seconds: {1}" -f $clock.Elapsed.TotalSeconds, $what
}

# Defender doesn't watch yet, so it leaves these alone for now.
foreach ($folder in 'C:\box-1', 'C:\box-2') {
    New-Item -ItemType Directory $folder | Out-Null
    Set-Content "$folder\shell.php" $code
    Set-Content "$folder\harmless.txt" 'hello'
}

# GitHub turns most of Defender off. On a normal PC, it looks everywhere and also asks
# Microsoft about files.
Remove-MpPreference -ExclusionPath C:\, D:\
Set-MpPreference -MAPSReporting Advanced
& $defender -SignatureUpdate

'== Defender scans a web shell' # if it doesn't find that, the next scan says nothing
$output = & $defender -Scan -ScanType 3 -File C:\box-1 -DisableRemediation
$output
if (-not ($output -match 'PHP/')) { throw "Defender doesn't work here" }

'== Defender scans the source code of ICE, and everything that was built'
& $defender -Scan -ScanType 3 -File $PWD.Path -DisableRemediation
if ($LASTEXITCODE -ne 0) { throw 'Defender takes a file of ICE for malware' }

'== ICE scans the web shell while Defender blocks it'
Set-MpPreference -DisableRealtimeMonitoring $false
# Defender says too early that it's ready. So this shows it one web shell after another
# until it blocks one.
New-Item -ItemType Directory C:\box-0 | Out-Null
Wait-Until {
    $path = "C:\box-0\$(New-Guid).php"
    try {
        [IO.File]::WriteAllText($path, $code)
        $null = [IO.File]::ReadAllText($path)
        Start-Sleep 1
        $false
    } catch {
        $true
    }
} 'Defender blocks a web shell'
$output = & $ice scan C:\box-1
$output
if ($LASTEXITCODE -ne 3) { throw "Expected exit code 3, but got $LASTEXITCODE" }
if (-not ($output -match 'another antivirus: ')) { throw "ICE doesn't say who blocks the file" }

'== The same in the background'
Remove-Item $findings -ErrorAction Ignore
& $ice start
Move-Item C:\box-2 "$HOME\box-2" # Defender only looks at a file when somebody opens it
Wait-Until { (Test-Path $findings) -and (Get-Content $findings) -match 'another antivirus: ' } 'ICE wrote that down'
Get-Content $findings

'== How much work ICE makes for Defender'
$folder = "$env:ProgramFiles\PowerShell"
foreach ($options in @('--all'), @()) {
    "ice scan ""$folder"" $options"
    $before = (Get-Process MsMpEng).TotalProcessorTime
    $output = & $ice scan $folder @options
    $output
    $seconds = ((Get-Process MsMpEng).TotalProcessorTime - $before).TotalSeconds
    "Defender needed {0:N1} seconds of processor time" -f $seconds
}
if (-not ($output -match "^Another .+ haven't changed")) { throw 'ICE has read everything again' }
if ($seconds -gt 5) { throw 'Defender still had to work' }
$off = @{ DisableRealtimeMonitoring = $true } # like this, ICE has nothing against this script
Set-MpPreference @off

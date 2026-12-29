# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the small programs in new-programs, and checks that ICE has nothing against them. People
# who learn C++ make such programs all the time. From the outside, they look a bit like malware:
# there is no icon, no version and no signature.
#
# The learned model has never seen these here. It has to stay that way, because otherwise this
# doesn't show anything. So nobody may use them for the training. The same goes for ICE itself.
param([Parameter(Mandatory)] [string] $IceExe)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $IceExe).Path
$sources = Get-ChildItem "$PSScriptRoot\new-programs\*" -Include *.cpp, *.c
$out = Join-Path ([IO.Path]::GetTempPath()) "new-programs-$PID"
$null = New-Item -ItemType Directory $out

# Visual Studio builds a program like this for debugging, and like this for other people.
$studio = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath
$ways = @{ debug = '/MDd /Od /Zi /JMC'; release = '/MD /O2 /GL' }
foreach ($bits in 32, 64) {
    $commands = @("call `"$studio\VC\Auxiliary\Build\vcvars$bits.bat`" > nul")
    foreach ($source in $sources) {
        $standard = if ($source.Extension -eq '.cpp') { '/std:c++20' }
        foreach ($way in $ways.Keys) {
            $commands += "cl /nologo /EHsc $standard $($ways[$way]) `"$source`" /Fe:`"$out\vs$bits-$way-$($source.BaseName).exe`" /link /MANIFEST:EMBED > nul"
        }
    }
    Set-Content "$out\build.cmd" $commands
    Push-Location $out
    cmd /c build.cmd
    Pop-Location
}
if (Get-Command g++ -ErrorAction Ignore) {
    foreach ($source in $sources) {
        $compiler = if ($source.Extension -eq '.cpp') { 'g++' } else { 'gcc' }
        $window = @(if (Select-String WinMain $source -Quiet) { '-mwindows' })
        & $compiler $source @window -lws2_32 -lgdi32 -lpsapi -o "$out\mingw-$($source.BaseName).exe"
        & $compiler $source @window -O2 -s -static -lws2_32 -lgdi32 -lpsapi -o "$out\mingw-static-$($source.BaseName).exe"
    }
}
$programs = @(Get-ChildItem $out -Filter *.exe)
if ($programs.Count -lt 4 * $sources.Count) { throw "Only $($programs.Count) of the programs could be built" }
$programs += Copy-Item (Join-Path (Split-Path $ice) *.exe) $out -PassThru

& $ice scan $out
$result = $LASTEXITCODE

'How close it was:'
$scores = foreach ($program in $programs) {
    $score = & $ice inspect $program.FullName | Select-String 'score: (\d+) points?' | Select-Object -First 1
    [pscustomobject] @{ Points = [int] $score.Matches[0].Groups[1].Value; Program = $program.Name }
}
$scores | Sort-Object Points -Descending | Select-Object -First 8 | Format-Table -HideTableHeaders
Remove-Item $out -Recurse
if ($result -ne 0) { throw 'ICE warns about a harmless program' }
exit 0

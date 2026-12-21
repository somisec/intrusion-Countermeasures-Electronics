# SPDX-License-Identifier: GPL-3.0-or-later
# Checks that `ice hash` gives the same answer as PowerShell's Get-FileHash
# for real Windows files. Example, from the main folder of the project:
#
#   .\tests\compare-with-get-filehash.ps1 -IceExe build\windows\apps\cli\Debug\ice.exe

param(
    [Parameter(Mandatory)] [string] $IceExe,
    [string] $Folder = "$env:SystemRoot\System32",
    [string] $Filter = '*.dll',
    [int] $Count = 100
)

$ErrorActionPreference = 'Stop'
$program = (Resolve-Path $IceExe).Path

$files = @(Get-ChildItem -Path $Folder -Filter $Filter -File | Select-Object -First $Count)
if ($files.Count -eq 0) {
    throw "No $Filter files found in $Folder"
}

foreach ($file in $files) {
    $expected = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash
    $actual = & $program hash $file.FullName

    # PowerShell ignores upper and lower case when it compares text.
    if ($LASTEXITCODE -ne 0 -or $actual -ne $expected) {
        throw "Different result for $($file.FullName): ice.exe says '$actual', Get-FileHash says '$expected'"
    }
}

Write-Output "ice.exe and Get-FileHash agree on $($files.Count) files."

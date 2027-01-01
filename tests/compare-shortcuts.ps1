# SPDX-License-Identifier: GPL-3.0-or-later
# Checks that ICE and Windows find the same target and the same arguments in a shortcut. It makes
# a few unusual ones, and also takes every shortcut on this PC. Example, from the main folder of
# the project:
#
#   .\tests\compare-shortcuts.ps1 -Dump build\windows\tests\Release\shortcut_dump.exe

param([Parameter(Mandatory)] [string] $Dump)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$shell = New-Object -ComObject WScript.Shell

$folder = Join-Path ([IO.Path]::GetTempPath()) "ice-shortcuts-$PID"
$programs = Join-Path $folder 'A folder with a long name\and another one (x86)'
New-Item -ItemType Directory $programs | Out-Null
Copy-Item "$env:SystemRoot\System32\where.exe" "$programs\a program.exe"
$examples = @(
    @("$programs\a program.exe", '-one "two three"'),
    @("$programs\not there anymore.exe", ''),
    @("$env:SystemRoot\System32\cmd.exe", "/c echo $('x' * 2000)"),
    @('%windir%\System32\notepad.exe', '%TEMP%\a.txt'),
    @("$env:SystemRoot\System32\drivers\etc\hosts", ''),
    @($programs, ''),
    @('\\localhost\C$\Windows\notepad.exe', 'a'),
    @('C:\', '')
)
for ($i = 0; $i -lt $examples.Count; $i++) {
    $shortcut = $shell.CreateShortcut("$folder\example $i.lnk")
    $shortcut.TargetPath, $shortcut.Arguments = $examples[$i]
    $shortcut.Description = 'An example'
    $shortcut.WorkingDirectory = $folder
    $shortcut.Save()
}

$count = 0
$same = 0
$other = @()
# The shortcuts of other users can lead to their desktop, and Windows shows the one of this user.
& $Dump $folder $env:ProgramData $HOME "$env:SystemRoot\ServiceProfiles" | ForEach-Object {
    $path, $targets, $arguments, $extra = $_ -split "`t"
    $shortcut = $shell.CreateShortcut($path)
    $count++
    $found = @($targets -split '\|' | Where-Object { $_ } |
            ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
    # Some shortcuts lead to something that isn't a file, and then both find nothing.
    $right = if ($shortcut.TargetPath) { $found -contains $shortcut.TargetPath.TrimEnd('\') } else { -not $found }
    if ($right -and $shortcut.Arguments -ceq $arguments -and $extra -eq 0) {
        $same++
    } else {
        $other += "$path`n  Windows: $($shortcut.TargetPath) $($shortcut.Arguments)`n  ICE:     $targets $arguments (and $extra bytes)"
    }
}
Remove-Item -Recurse $folder
$other
"ICE and Windows agree about $same of $count shortcuts."
if ($count -lt $examples.Count -or $other) { throw 'They have to agree about all of them' }

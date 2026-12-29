# SPDX-License-Identifier: GPL-3.0-or-later
# Installs free programs with Chocolatey, so that the learned model gets to know them. This is
# for GitHub's machines, and not for a PC that somebody still needs.
param(
    [Parameter(Mandatory)] [string] $List, # one name per line
    [int] $Part = 0,
    [int] $Parts = 1, # with 16, for example, this only takes every 16th program
    [int] $Minutes = 60 # after this time, it doesn't start with another one
)
$ErrorActionPreference = 'Stop'
$clock = [Diagnostics.Stopwatch]::StartNew()

$names = @(Get-Content $List)
for ($i = $Part; $i -lt $names.Count; $i += $Parts) {
    $name = $names[$i]
    if ($clock.Elapsed.TotalMinutes -gt $Minutes) { "No time left for $name"; continue }
    # Some installers wait for a click that never comes.
    $install = Start-Process choco -ArgumentList "install $name -y --no-progress --limit-output" -PassThru -RedirectStandardOutput output.txt -RedirectStandardError errors.txt
    $null = $install.Handle # without this, there is no exit code later
    if ($install.WaitForExit(4 * 60 * 1000)) {
        "${name}: $(if ($install.ExitCode -in 0, 1641, 3010) { 'installed' } else { "failed with $($install.ExitCode)" })"
    } else {
        "${name}: takes too long"
        taskkill /T /F /PID $install.Id | Out-Null
    }
}
exit 0

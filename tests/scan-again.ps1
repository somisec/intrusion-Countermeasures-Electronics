# SPDX-License-Identifier: GPL-3.0-or-later
# ICE remembers clean files, so the next scan only reads what is new or has changed. This
# script uses that the way somebody would do it on their PC, and tries to hide a change.
# Nothing in here is real malware. The script is for GitHub's machines, because it leaves some
# folders behind and changes how Windows treats drive D:.
param(
    [Parameter(Mandatory)] [string] $IceExe
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $IceExe).Path
$code = '<?php sys' + 'tem($_GET["cmd"]); ?>' # in halves, so nobody mistakes this script for malware

# Runs a scan and checks what ICE says.
function Test-Scan([string] $what, [string[]] $arguments, [int] $exitCode, [string[]] $expected) {
    Write-Host "== $what"
    $output = & $ice scan @arguments
    $output | Out-Host
    if ($LASTEXITCODE -ne $exitCode) { throw "Expected exit code $exitCode, but got $LASTEXITCODE" }
    foreach ($text in $expected) {
        if (-not ($output -match $text)) { throw "ICE doesn't say: $text" }
    }
}

# Puts a web shell into a file. It keeps its size, and the time of its last change.
function Hide-WebShell([IO.FileInfo] $file) {
    $old = $file.LastWriteTimeUtc
    $contents = [IO.File]::ReadAllBytes($file.FullName)
    [Text.Encoding]::ASCII.GetBytes($code).CopyTo($contents, 0)
    [IO.File]::WriteAllBytes($file.FullName, $contents)
    $file.LastWriteTimeUtc = $old
}

# The list starts with scripts. In a text, a web shell wouldn't get a line of its own.
function New-Folder([string] $folder) {
    Copy-Item "$env:ProgramFiles\Git\usr\share" $folder -Recurse
    Get-ChildItem $folder -Recurse -File | Sort-Object { $_.Extension -ne '.pl' }, { -$_.Length }
}

Remove-Item "$env:LOCALAPPDATA\ICE\checked-files-*" -ErrorAction Ignore # from earlier scans
$folder = 'C:\scan-again'
$files = New-Folder $folder
$all = '{0:N0}' -f $files.Count
Test-Scan 'The first scan' $folder 0 "^Checked $all files", '^ICE remembers the clean files'
Test-Scan 'The second one' $folder 0 '^Checked 0 files', "^Another $all files haven't changed"
Hide-WebShell $files[0]
Test-Scan 'One file with a web shell in it' $folder 3 '^Checked 1 file ', 'php_web_shell'
Test-Scan 'ICE never remembers a file with a finding' $folder 3 '^Checked 1 file ', 'php_web_shell'
Test-Scan 'Check everything again' $folder, '--all' 3 "^Checked $all files", 'php_web_shell'

# Drive D: of GitHub's machines has no journal, so Windows doesn't count the changes there.
$folder = 'D:\scan-again'
$files = New-Folder $folder
Test-Scan 'Without a journal' $folder 0 "^Checked $all files", "^ICE can't remember"
Test-Scan 'ICE has to read everything again' $folder 0 "^Checked $all files", "^ICE can't remember"
fsutil usn createjournal m=33554432 a=4194304 D:
Test-Scan 'With a journal' $folder 0 "^Checked $all files"
Test-Scan 'All files are older than the journal, and that is fine' $folder 0 '^Checked 0 files', "^Another $all files haven't changed"
Hide-WebShell $files[0]
Test-Scan 'One file with a web shell in it' $folder 3 '^Checked 1 file ', 'php_web_shell'
fsutil usn deletejournal /d /n D:
Hide-WebShell $files[1] # nobody counts this one
fsutil usn createjournal m=33554432 a=4194304 D:
Test-Scan 'With another journal' $folder 3 "^Checked $all files", '^Found 2 suspicious files'
fsutil usn deletejournal /d /n D:

Write-Host '== Stop in the middle of a scan'
$folder = 'C:\stop-here'
$null = New-Folder $folder
$null = New-Item -ItemType Directory "$folder\0" # ICE comes to this one last
$huge = [IO.File]::OpenWrite("$folder\0\huge.bin")
$huge.SetLength(4GB)
$huge.Close()
# Ctrl+C reaches every program in the window. With a group of its own, only ICE gets it, and
# then it has to be Ctrl+Break.
$output = python -c @'
import signal, subprocess, sys, time
ice = subprocess.Popen(sys.argv[1:], creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
time.sleep(5)
ice.send_signal(signal.CTRL_BREAK_EVENT)
ice.wait(20)
'@ $ice scan $folder --threads 1
$output
if (-not ($output -match '^Stopped\. ICE remembers')) { throw "ICE didn't save anything" }
Remove-Item "$folder\0" -Recurse
Test-Scan 'Nothing is lost' $folder 0 '^Checked 0 files', "^Another $all files haven't changed"
exit 0

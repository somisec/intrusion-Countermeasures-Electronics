# SPDX-License-Identifier: GPL-3.0-or-later
# Uses ICE in the background, the way somebody would do it on their PC: starts it, lets
# malware turn up, clicks on the dialog and stops it again. Nothing in here is real
# malware. The script is for GitHub's machines, because it stops ICE at the end.
#
# ice-watch.exe always runs, and it starts ice-worker.exe when there are files to look into.
param(
    [Parameter(Mandatory)] [string] $IceExe,
    # A list with the hash of "pretend this is a virus" on it, as Set-Content writes it.
    [Parameter(Mandatory)] [string] $Hashes
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $IceExe).Path
$findings = "$env:LOCALAPPDATA\ICE\findings.txt"
$startup = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

function Invoke-Ice {
    $output = & $ice @args
    if ($LASTEXITCODE -ne 0) { throw "ice $args gave exit code $LASTEXITCODE`: $output" }
    $output
}

function Wait-Until([scriptblock] $condition, [string] $what, [int] $seconds = 60) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $condition)) {
        if ($clock.Elapsed.TotalSeconds -gt $seconds) { throw "This didn't happen: $what" }
        Start-Sleep -Milliseconds 100
    }
    "After {0:N1} seconds: {1}" -f $clock.Elapsed.TotalSeconds, $what
}

function Wait-ForFinding([string] $verdict, [string] $path) {
    $line = "${verdict}: $path"
    Wait-Until { (Test-Path $findings) -and (Get-Content $findings) -contains $line } "ICE wrote ""$line"""
}

function Get-Worker { Get-Process ice-worker -ErrorAction Ignore }

function Show-Memory([Diagnostics.Process] $of) {
    "{0}: {1:N1} MB of memory for itself, {2:N1} MB of it in RAM right now" -f $of.Name, ($of.PrivateMemorySize64 / 1MB), ($of.WorkingSet64 / 1MB)
}

Remove-Item $findings -ErrorAction Ignore
$program = "$(Split-Path $ice)\ice-watch.exe"
Set-Content $program -Stream Zone.Identifier "[ZoneTransfer]`nZoneId=3" # as if it was downloaded
$output = Invoke-Ice start --hashes $Hashes
$output
if (-not ($output -match 'Unblock-File')) { throw "ICE doesn't say that Windows may block it" }
Unblock-File $program
$process = Get-Process ice-watch

'== A new file'
Set-Content "$HOME\fake-virus.txt" 'pretend this is a virus'
Wait-ForFinding malicious "$HOME\fake-virus.txt"
Show-Memory (Get-Worker)

'== A new program, so ICE needs the rules for malware families as well'
Copy-Item C:\Windows\System32\whoami.exe "$HOME\renamed.pdf.exe"
Wait-ForFinding suspicious "$HOME\renamed.pdf.exe"
Show-Memory (Get-Worker)

'== A folder that was somewhere else before'
$code = '<?php sys' + 'tem($_GET["cmd"]); ?>' # in halves, so nobody mistakes this file for malware
New-Item -ItemType Directory C:\box\inner | Out-Null
Set-Content C:\box\inner\notes.md "# How I got in`n`nI uploaded this file:`n`n$code"
Move-Item C:\box "$HOME\box"
Wait-ForFinding suspicious "$HOME\box\inner\notes.md"

'== One bad file among thousands of new ones'
New-Item -ItemType Directory "$HOME\many" | Out-Null
foreach ($i in 1..5000) { [IO.File]::WriteAllText("$HOME\many\$i.txt", "harmless $i") }
Set-Content "$HOME\many\fake-virus.txt" 'pretend this is a virus'
foreach ($i in 5001..10000) { [IO.File]::WriteAllText("$HOME\many\$i.txt", "harmless $i") }
Wait-ForFinding malicious "$HOME\many\fake-virus.txt"

# With a low priority, ICE needed more than three minutes for this.
'== A new file while other programs keep the processor busy'
$programs = foreach ($i in 1..(2 * [Environment]::ProcessorCount)) {
    Start-Process pwsh '-NoProfile', '-Command', 'while ($true) {}' -PassThru -WindowStyle Hidden
}
Start-Sleep 5
$clock = [Diagnostics.Stopwatch]::StartNew()
Set-Content "$HOME\fake-virus-2.txt" 'pretend this is a virus'
Wait-ForFinding malicious "$HOME\fake-virus-2.txt"
$programs | Stop-Process -Force
if ($clock.Elapsed.TotalSeconds -gt 20) { throw 'That took too long' }

'== A click on the message, and on the button in the dialog'
Add-Type -Namespace Windows -Name User32 -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string className, string title);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
'@
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Find-Watcher { [Windows.User32]::FindWindow('ICE background watcher', 'ICE') }
function Find-Dialog { [Windows.User32]::FindWindow('#32770', 'ICE') }
function Send-Message($window, $message, $wparam, $lparam) {
    if (-not [Windows.User32]::PostMessage($window, $message, $wparam, $lparam)) {
        throw "The window doesn't take the message $message"
    }
}
function Read-Dialog {
    try {
        $dialog = [Windows.Automation.AutomationElement]::FromHandle((Find-Dialog))
        $dialog.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition) |
            ForEach-Object { "  $($_.Current.AutomationId): $($_.Current.Name)" }
    } catch {} # it has just closed
}
Send-Message (Find-Watcher) 0x8001 0 0x405 # the same as a click on the message
Wait-Until { (Find-Dialog) -ne 0 } 'the dialog opened'
Read-Dialog
Send-Message (Find-Dialog) 0x466 100 0 # the same as a click on "Move to quarantine"
Wait-Until { -not (Test-Path "$HOME\fake-virus.txt") } 'the file is in quarantine'
Invoke-Ice quarantine

'== The files that ICE is not sure about'
Wait-Until { (Read-Dialog) -match 'renamed\.pdf\.exe' } 'there is a second dialog'
Read-Dialog
if ((Read-Dialog) -match 'notes\.md') { throw 'A text can not run, so nobody has to hear about it' }

'== What it needs while nothing happens'
# The worker ends after 30 seconds without a new file. If this fails, other programs didn't
# stop writing to these.
try {
    Wait-Until { -not (Get-Worker) } 'the worker has ended' 240
} catch {
    Get-ChildItem $HOME -Recurse -Force -File -ErrorAction Ignore |
        Where-Object LastWriteTime -gt (Get-Date).AddMinutes(-2) | ForEach-Object FullName
    throw
}
$process.Refresh()
$before = $process.TotalProcessorTime
Start-Sleep 60
$process.Refresh()
Show-Memory $process
"{0:N0} ms of processor time in one minute, {1:N1} seconds in total" -f ($process.TotalProcessorTime - $before).TotalMilliseconds, $process.TotalProcessorTime.TotalSeconds
if ($process.PrivateMemorySize64 -gt 30MB) { throw 'That is too much for a program that always runs' }

'== When somebody ends it in Task Manager'
Set-Content "$HOME\harmless.txt" 'hello'
Wait-Until { Get-Worker } 'the worker is back'
Stop-Process $process
$process.WaitForExit()
Wait-Until { -not (Get-Worker) } 'the worker has ended as well'

'== When Windows starts it'
$command = Get-ItemPropertyValue $startup 'ICE antivirus'
"The entry for that is $command"
cmd /c "start """" $command"
Wait-Until { (Find-Watcher) -ne 0 } 'ICE runs again'
Set-Content "$HOME\another-fake-virus.txt" 'pretend this is a virus'
Wait-ForFinding malicious "$HOME\another-fake-virus.txt"

'== Stop it'
Invoke-Ice stop
if (Get-Process ice-watch, ice-worker -ErrorAction Ignore) { throw 'It still runs' }
if (Get-ItemProperty $startup 'ICE antivirus' -ErrorAction Ignore) { throw 'It would still start with Windows' }
if (Test-Path 'HKCU:\Software\ICE antivirus') { throw 'It left something in the registry' }
Invoke-Ice stop

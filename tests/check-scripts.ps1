# SPDX-License-Identifier: GPL-3.0-or-later
# Lets ICE check scripts, the way somebody would do it on their PC: turns it on, runs scripts in
# every program that asks the antivirus, clicks on the dialog and turns it off again. Nothing in
# here does any harm. The "attack" is a text from Microsoft that every antivirus reports on purpose.
#
# This changes something for the whole PC, so it's for GitHub's machines.
param([Parameter(Mandatory)] [string] $IceExe, [string[]] $Options = @())

if (-not $env:GITHUB_ACTIONS) { throw 'Only run this on a PC that you can throw away.' }
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ice = (Resolve-Path $IceExe).Path
$findings = "$env:LOCALAPPDATA\ICE\findings.txt"
$folder = 'C:\scripts-test'
$protected = "$env:ProgramFiles\ICE antivirus"
$id = '{1CEB1668-B6C2-47BB-B704-CAAF86525A72}'
$evil = 'AMSI Test Sam' + 'ple: 7e72c3ce-861b-4339-8740-0ac1484c1386' # in halves, so Defender doesn't block this file
New-Item -ItemType Directory $folder | Out-Null

function Invoke-Ice {
    $output = & $ice @args
    if ($LASTEXITCODE -ne 0) { throw "ice $args gave exit code $LASTEXITCODE`: $output" }
    $output
}

function Wait-Until([scriptblock] $condition, [string] $what, [int] $seconds = 60) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $condition)) {
        if ($clock.Elapsed.TotalSeconds -gt $seconds) {
            Get-Content $findings -Tail 20 -ErrorAction Ignore | Out-Host
            throw "This didn't happen: $what"
        }
        Start-Sleep -Milliseconds 100
    }
    "After {0:N1} seconds: {1}" -f $clock.Elapsed.TotalSeconds, $what
}

# Runs a file and says what happened to it: blocked, ran, or something else.
function Test-Script([string] $program, [string] $file) {
    $options = @(if ($program -match 'cscript') { '//nologo' } else { '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File' })
    $output = & $program @options $file 2>&1 | Out-String
    if ($output -match 'blocked by your antivirus') { 'blocked' } elseif ($output -match 'it ran') { 'ran' } else { $output }
}
function Assert-Script([string] $expected, [string] $program, [string] $file) {
    $result = Test-Script $program $file
    "  {0}: {1} with {2}" -f $result, (Split-Path $file -Leaf), $program
    if ($result -ne $expected) { throw "It should be $expected" }
}

# Every script is a bit different, because ICE doesn't tell the user the same thing twice.
$script:count = 0
function New-Script([string] $ending, [string] $contents) {
    $script:count++
    $file = "$folder\$($script:count)$ending"
    $comment = @{ '.ps1' = '#'; '.js' = '//'; '.vbs' = "'" }[$ending]
    [IO.File]::WriteAllText($file, "$contents`r`n$comment $($script:count)", [Text.Encoding]::Unicode)
    $file
}
function New-EvilScript([string] $ending) {
    New-Script $ending $(switch ($ending) {
        '.ps1' { "'$evil'; 'it ran'" }
        '.js' { "new ActiveXObject('WScript.Shell').Run('cmd.exe /c rem $evil', 0, true); WScript.Echo('it ran');" }
        '.vbs' { "CreateObject(`"WScript.Shell`").Run `"cmd.exe /c rem $evil`", 0, True : WScript.Echo `"it ran`"" }
    })
}
function New-GoodScript([string] $ending) {
    New-Script $ending $(switch ($ending) {
        '.ps1' { "Get-Date | Out-Null; 'it ran'" }
        '.js' { "new ActiveXObject('WScript.Shell').Run('cmd.exe /c rem harmless', 0, true); WScript.Echo('it ran');" }
        '.vbs' { "CreateObject(`"WScript.Shell`").Run `"cmd.exe /c rem harmless`", 0, True : WScript.Echo `"it ran`"" }
    })
}

function Measure-Start([string] $program) {
    $times = foreach ($i in 1..11) {
        (Measure-Command { & $program -NoProfile -Command '$a = 1; $b = 2; $c = $a + $b' }).TotalMilliseconds
    }
    ($times | Sort-Object)[5] # the one in the middle
}

$powershell = 'powershell.exe'
$old_powershell = "$env:windir\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
$programs = [ordered] @{
    $powershell = '.ps1'; $old_powershell = '.ps1'; 'pwsh.exe' = '.ps1'
    'cscript.exe' = '.js', '.vbs'; "$env:windir\SysWOW64\cscript.exe" = '.js', '.vbs'
}

'== Before'
$state = Invoke-Ice scripts
$state
if ($state -notmatch "doesn't check scripts") { throw 'It should be off' }
Assert-Script ran $powershell (New-EvilScript '.ps1')
$without = @{}
foreach ($program in $powershell, 'pwsh.exe') { $without[$program] = Measure-Start $program }

'== Turn it on'
Remove-Item $findings -ErrorAction Ignore
$output = Invoke-Ice start @Options
if (-not ($output -match 'ice scripts on')) { throw "ICE doesn't say that it could check scripts as well" }
Invoke-Ice scripts on
$state = Invoke-Ice scripts
$state
if (@($state).Count -ne 1 -or $state -notmatch '^Windows asks ICE') { throw 'Something is missing' }
if (-not ((Invoke-Ice start @Options) -match '^ICE also checks every script')) { throw 'ICE should say that it checks scripts now' }
Get-ChildItem $protected | ForEach-Object { "  $($_.Name): $($_.Length) bytes" }

'== Every program that asks'
foreach ($program in $programs.Keys) {
    foreach ($ending in $programs[$program]) {
        Assert-Script ran $program (New-GoodScript $ending)
        $file = New-EvilScript $ending
        Assert-Script blocked $program $file
        Wait-Until { (Get-Content $findings) -contains "    file: $file" } 'ICE wrote that down'
        if ((Get-Content $findings) -notcontains "blocked: a script in $(Split-Path $program -Leaf)") { throw 'The name of the program is missing' }
    }
}

'== Scripts that hide what they do'
$disguised = [ordered] @{
    'in pieces' = "'AMSI Te' + 'st Sam' + 'ple: 7e72c3ce-861b-4339-87' + '40-0ac1484c1386'"
    'in another order' = "'{1}{0}' -f 'ple: 7e72c3ce-861b-4339-8740-0ac1484c1386', 'AMSI Test Sam'"
    'as Base64' = "'$([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($evil)))'"
    'behind a zero' = "'a$([char] 0)b'; '$evil'"
    'behind three million letters' = "#$('x' * 3000000)`n'$evil'"
}
foreach ($trick in $disguised.Keys) {
    "$trick`:"
    Assert-Script blocked $powershell (New-Script '.ps1' "$($disguised[$trick]); 'it ran'")
}

'== A program that is only in the memory of another one'
# .NET stores a description with one byte for each letter, and that's how the rule looks for it.
$code = "[assembly: System.Reflection.AssemblyDescription(`"$evil`")] public class Example {}"
Add-Type -TypeDefinition $code -OutputAssembly "$folder\example.dll" # this window doesn't ask ICE yet
powershell.exe -NoProfile -Command "[Reflection.Assembly]::Load([IO.File]::ReadAllBytes('$folder\example.dll')) | Out-Null"
Wait-Until { (Get-Content $findings) -contains 'suspicious: a program in the memory of powershell.exe' } 'ICE found it'

'== The button in the dialog'
Add-Type -Namespace Windows -Name Functions -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string className, string title);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr process);
'@
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Find-Dialog { [Windows.Functions]::FindWindow('#32770', 'ICE') }
function Read-Dialog {
    try {
        $dialog = [Windows.Automation.AutomationElement]::FromHandle((Find-Dialog))
        $dialog.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition) |
            ForEach-Object { "  $($_.Current.AutomationId): $($_.Current.Name)" }
    } catch {} # it has just closed
}
Invoke-Ice stop | Out-Null # this forgets everything from above
Invoke-Ice start @Options | Out-Null
$file = New-EvilScript '.ps1'
Assert-Script blocked $powershell $file
Wait-Until { (Get-Content $findings) -contains "    file: $file" } 'ICE has found it'
$watcher = [Windows.Functions]::FindWindow('ICE background watcher', 'ICE')
[Windows.Functions]::PostMessage($watcher, 0x8001, 0, 0x405) | Out-Null # a click on the message
Wait-Until { (Read-Dialog) -match 'Allow it' } 'the dialog opened'
Read-Dialog
Assert-Script blocked $powershell $file
[Windows.Functions]::PostMessage((Find-Dialog), 0x466, 102, 0) | Out-Null # and one on "Allow it"
Wait-Until { (Get-Content $findings) -contains "trusted: $file" } 'ICE trusts the script'
Assert-Script ran $powershell $file
Assert-Script blocked $powershell (New-EvilScript '.ps1')

'== The same with a command'
$file = New-EvilScript '.vbs'
Assert-Script blocked 'cscript.exe' $file
Invoke-Ice trust $file
Assert-Script ran 'cscript.exe' $file

'== What it costs'
foreach ($program in $without.Keys) {
    $with = Measure-Start $program
    "{0} needs {1:N0} ms to start, and {2:N0} ms without ICE" -f $program, $with, $without[$program]
    if ($with -gt $without[$program] + 150) { throw 'That is too slow' }
}
$watch = Get-Process ice-watch
"ICE in the background needs {0:N1} MB for itself" -f ($watch.PrivateMemorySize64 / 1MB)
if ($watch.PrivateMemorySize64 -gt 30MB) { throw 'That is too much for a program that always runs' }

'== ICE does not answer, but nobody has to wait for long'
[Windows.Functions]::NtSuspendProcess($watch.Handle) | Out-Null
$time = (Measure-Command { Assert-Script ran $powershell (New-EvilScript '.ps1') | Out-Host }).TotalSeconds
"That took {0:N1} seconds" -f $time
if ($time -gt 15) { throw 'That is too long' }
[Windows.Functions]::NtResumeProcess($watch.Handle) | Out-Null
Assert-Script blocked $powershell (New-EvilScript '.ps1')

'== Somebody ends ICE in Task Manager'
Stop-Process $watch
$watch.WaitForExit()
Assert-Script ran $powershell (New-EvilScript '.ps1')
Invoke-Ice start @Options | Out-Null
Assert-Script blocked $powershell (New-EvilScript '.ps1')

'== Everybody can see that PowerShell loads a part of ICE'
$output = @(& $ice startup --show-all | Where-Object { $_ -match 'ice-amsi' })
$output
if (-not ($output -match 'ice-amsi-[0-9a-f]{8}\.dll')) { throw 'It is not on the list' }
if ($output -match '^(suspicious|malicious):') { throw 'ICE has something against its own library' }

'== Turn it off, while a program still uses it'
$open = Start-Process $powershell '-NoProfile', '-Command', "'this loads the library'; Start-Sleep 300" -PassThru -WindowStyle Hidden
Wait-Until { $open.Refresh(); $open.Modules.ModuleName -match 'ice-amsi' } 'the library is in PowerShell'
Invoke-Ice scripts off
Assert-Script ran $powershell (New-EvilScript '.ps1')
Invoke-Ice scripts on
Assert-Script blocked $powershell (New-EvilScript '.ps1')
# Windows deletes the old library with the next restart. It must not take the new one with it.
$waiting = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations
$waiting | Where-Object { $_ -match 'ICE antivirus' } | ForEach-Object { "  Windows will delete $_" }
if ($waiting -match 'ICE antivirus\\ice-amsi') { throw 'This library is still in use' }

'== Nothing stays behind'
Stop-Process $open
$open.WaitForExit()
Invoke-Ice stop
Invoke-Ice scripts off
foreach ($software in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
    if ((Test-Path "$software\Microsoft\AMSI\Providers\$id") -or (Test-Path "$software\Classes\CLSID\$id")) { throw 'It left something in the registry' }
}
# A part of Windows can have loaded an old library as well. That one waits for the next restart.
$waiting = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations -join "`n"
foreach ($file in Get-ChildItem $protected -ErrorAction Ignore) {
    "  $($file.Name) is still in use, by: $((Get-Process | Where-Object { $_.Modules.FileName -match 'ICE antivirus' }).Name)"
    if (-not $waiting.Contains($file.FullName)) { throw "It left $file behind" }
}

# SPDX-License-Identifier: GPL-3.0-or-later
# Writes harmless programs into the places where Windows looks for something to start, and checks
# that `ice startup` finds every one of them. It changes many settings, and some of them stay. So
# it's only for a PC that nobody needs afterwards, like those of GitHub.

param([Parameter(Mandatory)] [string] $IceExe, [string[]] $Options = @())

if (-not $env:GITHUB_ACTIONS) { throw 'Only run this on a PC that you can throw away.' }
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ice = (Resolve-Path $IceExe).Path
$folder = 'C:\startup-test'
New-Item -ItemType Directory $folder | Out-Null
$signIn = 'When you sign in'
$windows = 'Together with Windows'
$drivers = 'Drivers'
$times = 'At certain times, or when something happens'
$programs = 'Together with other programs'
$expected = [ordered] @{} # the group for every file
$tricks = [ordered] @{} # the sign for every entry

# Every place gets a program of its own, and it's always a copy of ICE.
function New-Program([string] $name, [string] $group) {
    Copy-Item $ice "$folder\$name"
    $expected["$folder\$name"] = $group
    "$folder\$name"
}
function Set-Value([string] $key, [string] $name, $value, [string] $type = 'String') {
    if (-not (Test-Path $key)) { New-Item -Force $key | Out-Null }
    New-ItemProperty -Force $key -Name $name -Value $value -PropertyType $type | Out-Null
}

$user = 'HKCU:\Software\Microsoft\Windows\CurrentVersion'
$pc = 'HKLM:\Software\Microsoft\Windows\CurrentVersion'
$nt = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion'
$control = 'HKLM:\System\CurrentControlSet\Control'
$services = 'HKLM:\System\CurrentControlSet\Services'

# Commands
Set-Value "$user\Run" 'User' "`"$(New-Program 'user run.exe' $signIn)`" -x"
Set-Value "$pc\Run" 'PC' (New-Program 'pc run.exe' $signIn)
Set-Value 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' 'Old' (New-Program 'old.exe' $signIn)
Set-Value "$user\RunOnce" 'Once' (New-Program 'once.exe' $signIn)
Set-Value "$pc\RunOnceEx\0001" '1' "$(New-Program 'once.dll' $signIn)|Run|x"
Set-Value "$user\Policies\Explorer\Run" 'Policy' (New-Program 'policy.exe' $signIn)
Set-Value "$pc\Run" 'Variable' '%SystemDrive%\startup-test\variable.exe' ExpandString
New-Program 'variable.exe' $signIn | Out-Null
$userinit = (Get-ItemProperty "$nt\Winlogon").Userinit
Set-Value "$nt\Winlogon" 'Userinit' "$userinit$(New-Program 'after userinit.exe' $signIn),"
Set-Value 'HKLM:\Software\Microsoft\Active Setup\Installed Components\{1CE00000-0000-0000-0000-000000000001}' 'StubPath' (New-Program 'setup.exe' $signIn)
Set-Value 'HKCU:\Environment' 'UserInitMprLogonScript' (New-Program 'logon.exe' $signIn)
Set-Value 'HKCU:\Control Panel\Desktop' 'ScreenSaveActive' '1'
Set-Value 'HKCU:\Control Panel\Desktop' 'SCRNSAVE.EXE' (New-Program 'saver.scr' $times)
Set-Value "$nt\Image File Execution Options\no-such-program.exe" 'Debugger' (New-Program 'debugger.exe' $programs)
Set-Value "$nt\SilentProcessExit\no-such-program.exe" 'MonitorProcess' (New-Program 'monitor.exe' $programs)
Set-Value "$nt\AeDebug" 'Debugger' (New-Program 'after a crash.exe' $times)
Set-Value "$nt\Accessibility\ATs\ICE test" 'StartExe' (New-Program 'reader.exe' $times)
Set-Value "$control\BootVerificationProgram" 'ImagePath' (New-Program 'boot.exe' $windows)
Set-Content "$folder\script.ps1" '# nothing'
$expected["$folder\script.ps1"] = $signIn
Set-Value "$user\Run" 'Script' "powershell.exe -WindowStyle Hidden -File $folder\script.ps1"

# Libraries
Set-Value "$control\Print\Monitors\ICE test" 'Driver' (New-Program 'printer.dll' $windows)
$packages = (Get-ItemProperty "$control\Lsa").'Notification Packages'
New-Program 'password.dll' $windows | Out-Null
Set-Value "$control\Lsa" 'Notification Packages' ($packages + "$folder\password") MultiString
Set-Value 'HKLM:\Software\Microsoft\NetSh' 'ICE test' (New-Program 'netsh.dll' $programs)
Set-Value "$control\Terminal Server\AddIns\ICE test" 'Path' (New-Program 'remote.dll' $programs)
Set-Value 'HKCU:\Environment' 'DOTNET_STARTUP_HOOKS' (New-Program 'a hook.dll' $programs)
$classes = 'Software\Classes\CLSID\{1CE00000-0000-0000-0000-00000000000'
Set-Value "HKLM:\${classes}2}\InprocServer32" '(default)' 'C:\Windows\System32\kernel32.dll'
Set-Value "HKCU:\${classes}2}\InprocServer32" '(default)' (New-Program 'class.dll' $programs)
Set-Value "HKLM:\${classes}3}\InprocServer32" '(default)' 'C:\Windows\System32\kernel32.dll'
Set-Value "HKCU:\${classes}3}\InprocServer32" '(default)' 'C:\Windows\System32\scrobj.dll'
Set-Value "HKCU:\${classes}3}\ScriptletURL" '(default)' (New-Program 'class.sct' $programs)
$tricks['{1CE00000-0000-0000-0000-000000000003}'] = 'disguised_script'

# Services and drivers
New-Service 'ICE test' -BinaryPathName "`"$(New-Program 'a service.exe' $windows)`" -run" | Out-Null
Set-Value "$services\ICE test 2" 'Type' 32 DWord
Set-Value "$services\ICE test 2" 'Start' 2 DWord
Set-Value "$services\ICE test 2" 'ImagePath' '%SystemRoot%\system32\svchost.exe -k netsvcs' ExpandString
Set-Value "$services\ICE test 2\Parameters" 'ServiceDll' (New-Program 'service.dll' $windows) ExpandString
Set-Value "$services\ICE test 3" 'Type' 1 DWord
Set-Value "$services\ICE test 3" 'Start' 3 DWord
Set-Value "$services\ICE test 3" 'ImagePath' "\??\$(New-Program 'driver.sys' $drivers)" ExpandString

# The startup folder, and PowerShell
function New-Shortcut([string] $name, [string] $target, [string] $arguments) {
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut("$([Environment]::GetFolderPath('Startup'))\$name.lnk")
    $shortcut.TargetPath = $target
    $shortcut.Arguments = $arguments
    $shortcut.Save()
}
New-Shortcut 'ICE test' (New-Program 'shortcut.exe' $signIn)
$powershell = "$([Environment]::GetFolderPath('MyDocuments'))\WindowsPowerShell\profile.ps1"
New-Item -Force $powershell -Value '# nothing' | Out-Null
$expected[$powershell] = $programs

# Scheduled tasks. Only Windows itself can hide one from everybody, so another task does that.
$never = New-ScheduledTaskTrigger -Once -At '2099-01-01'
function New-Task([string] $name, $trigger, [string] $program, [string] $arguments, [string] $account = $env:USERNAME) {
    $action = New-ScheduledTaskAction -Execute $program -Argument $arguments
    $settings = New-ScheduledTaskSettingsSet -Hidden
    Register-ScheduledTask -TaskName $name -TaskPath '\ICE\' -User $account -Trigger $trigger -Settings $settings -Action $action | Out-Null
}
New-Task 'Logon' (New-ScheduledTaskTrigger -AtLogOn) (New-Program 'logon task.exe' $signIn) '-x'
New-Task 'Time' $never (New-Program 'task.exe' $times) '-x'
New-Task 'No trace' $never 'cmd.exe' '/c exit'
New-Task 'Remover' $never 'reg.exe' 'delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\ICE\No trace" /v SD /f' 'SYSTEM'
Start-ScheduledTask -TaskPath '\ICE\' -TaskName 'Remover'
$tricks['No trace'] = 'hidden_task'

# WMI
$question = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_Service' AND TargetInstance.Name = 'no such service'"
$wmi = @{ Namespace = 'root/subscription' }
$filter = New-CimInstance @wmi __EventFilter -Property @{ Name = 'ICE test'; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'; Query = $question }
$consumer = New-CimInstance @wmi CommandLineEventConsumer -Property @{ Name = 'ICE test'; CommandLineTemplate = "`"$(New-Program 'wmi.exe' $times)`" -x" }
New-CimInstance @wmi __FilterToConsumerBinding -Property @{ Filter = [ref] $filter; Consumer = [ref] $consumer } | Out-Null

# And now the tricks. All of these commands are harmless, and nobody runs them.
$text = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'harmless'"))
Set-Value "$user\Run" 'Scrambled' "powershell.exe -NoLogo -enc $text"
$tricks['Scrambled'] = 'hidden_command'
Set-Content "$folder\photo.jpg" 'no photo'
Set-Content "$folder\photo.jpg:script.vbs" "' nothing"
Set-Value "$user\Run" 'Behind' "wscript.exe $folder\photo.jpg:script.vbs"
$tricks['Behind'] = 'hidden_file'
$keys = 'set' + 'hc.exe' # in halves, so nobody mistakes this script for an attack
Set-Value "$nt\Image File Execution Options\$keys" 'Debugger' (New-Program 'keys.exe' $programs)
$tricks[$keys] = 'lock_screen'
$settings = 'ms-set' + 'tings'
Set-Value "HKCU:\Software\Classes\$settings\shell\open\command" '(default)' (New-Program 'settings.exe' $programs)
$tricks[$settings] = 'stolen_rights'
Set-Value 'HKCU:\Software\Classes\scrfile\shell\open\command' '(default)' "$(New-Program 'first.exe' $programs) `"%1`""
$tricks['scrfile'] = 'every_program'

# A copy of a part of Windows keeps its signature, and only the name is another one.
New-Item -ItemType Directory "$folder\System32" | Out-Null
Copy-Item "$env:SystemRoot\System32\whoami.exe" "$folder\System32\svchost.exe"
$expected["$folder\System32\svchost.exe"] = $signIn
Set-Value "$user\Run" 'Fake' "$folder\System32\svchost.exe"
Copy-Item "$env:SystemRoot\System32\cmd.exe" "$folder\updater.exe"
$expected["$folder\updater.exe"] = $signIn
Set-Value "$user\Run" 'Updater' "$folder\updater.exe /c echo nothing"

# Everybody can write to this folder of Windows. But then, the file belongs to that user.
$temp = "$env:SystemRoot\Temp\helper.exe"
Copy-Item "$env:SystemRoot\System32\cmd.exe" $temp
icacls $temp /setowner $env:USERNAME | Out-Null
$expected[$temp] = $signIn
Set-Value "$user\Run" 'Helper' $temp

# These don't start, and the list only counts them.
Set-Value "$user\Run" 'Off' (New-Program 'off.exe' 'nowhere')
Set-Value "$user\Explorer\StartupApproved\Run" 'Off' ([byte[]] (3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) Binary
Set-Value "$user\Run" 'Gone' 'C:\Program Files\ICE test\gone.exe'
$expected['C:\Program Files\ICE test\gone.exe'] = 'nowhere'

# And nobody has checked these.
Set-Value "$user\Run" 'Lost' "$folder\gone.exe"
Set-Value "$user\Run" 'Command' 'cmd.exe /c echo nothing'
Set-Value "$user\Run" 'Part of Windows' 'hostname.exe -x'
New-Shortcut 'Command in a shortcut' "$env:SystemRoot\System32\cmd.exe" '/c echo nothing else'
Set-Value "$user\Run" 'Far away' '\\no-such-server\share\far.exe'

Start-Sleep 3 # for the task that hides another one
$output = & $ice startup @Options
$code = $LASTEXITCODE
$output

$problems = @()
if ($code -ne 3) { $problems += "ICE ended with $code and not with 3" }
foreach ($file in $expected.Keys) {
    $group = 'nowhere'
    $found = 'nowhere'
    foreach ($line in $output) {
        if ($line -match '^(\S.*):$') { $group = $Matches[1] }
        if ($line.StartsWith('  ') -and $line.EndsWith($file)) { $found = $group; break }
    }
    if ($found -ne $expected[$file]) { $problems += "$file is $found, and not under $($expected[$file])" }
}
$text = $output -join "`n"
foreach ($entry in $tricks.Keys) {
    $start = $text.IndexOf("suspicious: $entry ")
    if ($start -lt 0 -or -not ($text.Substring($start) -split "`n    where:")[0].Contains("($($tricks[$entry]))")) {
        $problems += "$entry has no $($tricks[$entry])"
    }
}
$parts = @(
    "that's: Write-Output 'harmless'"
    'svchost.exe is the name of a part of Windows'
    '(only a command)                  cmd.exe /c echo nothing'
    '(only a command)                  hostname.exe -x'
    'System32\cmd.exe" /c echo nothing else]'
    '(not checked)                     \\no-such-server\share\far.exe'
    '(nothing there)                   C:\startup-test\gone.exe'
)
foreach ($part in $parts) {
    if (-not $text.Contains($part)) { $problems += "nothing about: $part" }
}
if ($problems) { throw "`n" + ($problems -join "`n") }
"ICE has found all $(@($expected.Values -ne 'nowhere').Count) files and $($tricks.Count) tricks."
exit 0 # the last program that ran was ICE, and it has found something

// SPDX-License-Identifier: GPL-3.0-or-later

// Tricks of scripts that need regular expressions to find them, so only YARA-X can run these rules.
// A pattern must not have a gap like .{0,100} in it. php_tricks.yar explains why.

// Windows has functions for asking the antivirus, and for writing something into the event log. With
// other bytes at their start, they don't do that anymore. A script needs their names as a text for
// it, and there are harmless scripts that only tell PowerShell how to use them.
rule script_changes_functions_of_windows {
    meta:
        description = "A script that changes Windows, so that the antivirus or the event log don't see it"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        $function = /(["']|\n)(AmsiScanB\x75ffer|AmsiScanStr\x69ng|AmsiOpenS\x65ssion|AmsiInit\x69alize|EtwEventWr\x69te|NtTraceEv\x65nt)(["']|\r|\n|$)/ nocase
        $allow = "VirtualPr\x6Ftect" nocase
        $change1 = /Marshal(\]::|\.)(C\x6Fpy|Write(Byte|Int16|Int32|Int64|IntPtr))\b/ nocase
        $change2 = /\b(WriteProcessM\x65mory|RtlMoveM\x65mory|RtlCopyM\x65mory|CopyM\x65mory|memcpy)["']?(\(|\)|\.Invoke)/ nocase
    condition:
        not $program at 0 and $function and $allow and any of ($change*)
}

// Windows has a list of every antivirus that wants to see scripts. Nobody gets a script anymore if
// this list is empty.
rule script_removes_the_antivirus_from_windows {
    meta:
        description = "A script that stops Windows from showing scripts to the antivirus"
        ice_about = "scripts"
        ice_when_running = "malicious"
    strings:
        $powershell = /\b(Remove-Item|ri|rm|del|rd|rmdir|erase)\s{1,5}(-(Literal)?Path\s{1,5})?["']?(Registry::)?(HKLM|HKEY_LOCAL_MACHINE):?\\SOFTWARE\\(Microsoft\\AMSI|Classes\\CLSID\\\{(2781761E-28E0-4109-99FE-B9D127C57AFE|1CEB1668-B6C2-47BB-B704-CAAF86525A72))/ nocase
        $command = /\breg(\.exe)?\s{1,5}delete\s{1,5}["']?(HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(Microsoft\\AMSI|Classes\\CLSID\\\{(2781761E-28E0-4109-99FE-B9D127C57AFE|1CEB1668-B6C2-47BB-B704-CAAF86525A72))/ nocase
    condition:
        any of them
}

// Most people copy this trick, and only hide the names in it. The names don't matter here: no
// harmless script changes a hidden field of PowerShell itself like this.
rule script_changes_powershell_itself {
    meta:
        description = "A script that changes a hidden part of PowerShell"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $itself = /\[Ref\]\s?\.\s?['"]?Assembly['"]?\s?\.\s?['"]?GetTypes?\b/ nocase
        $hidden = /\bNonPublic['"]?\s?,\s?['"]?Static\b|\bStatic['"]?\s?,\s?['"]?NonPublic\b/ nocase
        $change1 = /\.\s?['"]?SetValue['"]?\s?\(\s?\$null\s?,/ nocase
        $change2 = "Marshal]::C\x6Fpy" nocase
        $change3 = "Marshal]::WriteInt\x332" nocase
    condition:
        $itself and $hidden and any of ($change*)
}

rule script_turns_off_defender {
    meta:
        description = "A script that turns off a part of Microsoft Defender"
        ice_about = "scripts"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        $command = "Set-MpPref\x65rence" nocase
        $option = /-Disable(RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|IOAVProtection|BlockAtFirstSeen|IntrusionPreventionSystem)[\s:]{1,5}(\$true|1)\b/ nocase
        // The same in short. Nobody types it like that by hand.
        $short = /\s-(drtm|dbm|dscrptsc|dioavp)[\s:]{1,5}(\$true|1)\b/ nocase
        $policy = "\\Policies\\Microsoft\\Windows Def\x65nder" nocase
        $value = /DisableAnti(Spyware|Virus)["']?(\s{1,5}|,\s?)(\/t REG_DWORD |-(Property)?Type ["']?DWord["']? )?(-Value |\/d )?["']?(0x0{0,7})?1\b/ nocase
        // Or it takes all of Defender out of Windows.
        $remove1 = /\b(Disable-WindowsOptionalFeature|(Uninstall|Remove)-WindowsFeature)\b/ nocase
        $remove2 = /\bWindows-Defend\x65r(-Gui|-Features)?["'\s]/ nocase
        // Programmers often tell Defender to leave out a folder. But not the whole disk, or a place
        // where malware likes to be.
        $place = /(Add|Set)-MpPreference\s{1,5}-ExclusionPath\s{1,5}["']?([a-z]:\\?|\$env:(SystemDrive|windir|ProgramData|USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP|PUBLIC)\\?)["']?([\s;,|)]|$)/ nocase
        $ending = /(Add|Set)-MpPreference\s{1,5}-ExclusionExtension\s{1,5}["']?\.?(exe|dll|ps1|scr|bat|cmd|js|vbs)\b/ nocase
    condition:
        not $program at 0 and
        (($command and ($option or $short)) or ($policy and $value) or all of ($remove*) or
         $place or $ending)
}

// The registry decides where a task of Windows finds its program. This one starts with all rights.
rule script_gets_all_rights_through_a_task {
    meta:
        description = "A script that becomes administrator without asking you"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $variable = /\\Environment["']?\s{1,5}(-Name |\/v )?["']?windir\b/ nocase
        $task = "SilentCl\x65anup" nocase
    condition:
        $variable and $task
}

// Every copy that there is, one after another. A backup program only removes its own one.
rule script_removes_all_shadow_copies {
    meta:
        description = "A script that removes the copies that Windows keeps of your files"
        ice_about = "scripts"
    strings:
        $each = /Win32_Shadowcopy['"]?\)?\s{0,5}\|\s{0,5}(ForEach-Object|ForEach|%)\s{0,5}(-Process\s{1,5})?\{\s{0,5}(\$_\.Delete\(|Remove-(Wmi|Cim))/ nocase
        $pipe = /Win32_Shadowcopy['"]?\)?\s{0,5}\|\s{0,5}Remove-(WmiObject|CimInstance)/ nocase
    condition:
        any of them
}

// For JavaScript and Visual Basic, Windows doesn't hand over the script, but a list of everything
// that it has done so far. Each line has the name of a part of Windows, a function and its
// arguments. So it doesn't matter how the script was written.
rule script_brings_a_program_and_starts_it {
    meta:
        description = "A script that brings a program to this PC and starts it"
        ice_about = "scripts"
        ice_in_large_files = "clean"
    strings:
        $download = /\b(IXMLHTTPRequest|IServerXMLHTTPRequest2?|IWinHttpRequest)\.s\x65nd\(/ nocase
        $file = "_Stream.SaveToF\x69le(" nocase
        $program = /\b_Stream\.SaveToF\x69le\("[^"\r\n]{1,260}\.(exe|dll|scr|com|pif|cpl|hta|msi|js|jse|vbs|vbe|wsf|ps1|bat|cmd|lnk)"/ nocase
        // Windows doesn't know the names of the functions in WMI, so they are only numbers there.
        $start = /\b(IWshShell[23]?\.(Run|Exec)|IShellDispatch[2-6]?\.(ShellExecute|Open)|ISWbemObjectEx?\.(Create|_0[0-9A-F]{7}))\(/ nocase
    condition:
        $start and ($program or ($download and $file))
}

// A connection, and something that runs each line that comes through it and sends back the answer.
// shells.yar has a rule for the same thing, but only for small scripts.
rule powershell_reverse_shell_in_one_line {
    meta:
        description = "A PowerShell script that does what somebody else types"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $connect = "Net.Sockets.TCPCl\x69ent" nocase
        $stream = "GetStr\x65am" nocase
        $run = /\b(iex|Invoke-Expr\x65ssion)\s{1,5}(-Command\s{1,5})?\$?\w{1,40}\s{0,5}2>&1\s{0,5}\|\s{0,5}Out-Str\x69ng/ nocase
    condition:
        all of them
}

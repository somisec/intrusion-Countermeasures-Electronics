// SPDX-License-Identifier: GPL-3.0-or-later

// Scripts that look for the passwords of the user.

// One program of Windows, lsass.exe, knows the passwords of everybody who is signed in. Other parts
// of Windows can write its whole memory into a file.
rule script_copies_windows_passwords {
    meta:
        description = "A script that copies the passwords of Windows out of its memory"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        $process1 = "ls\x61ss" nocase
        $process2 = /\b(Get-Process|gps|ps)\s{1,5}(-Name\s{1,5})?["']?ls\x61ss/ nocase
        $library = /\bcomsv\x63s(\.dll)?["']?\s{0,5},?\s{0,5}["']?(MiniD\x75mp|#\+?0{0,5}24)\b/ nocase
        $function = "MiniDumpWr\x69teDump" nocase
        $leaks1 = "rdrleakd\x69ag" nocase
        $leaks2 = "fullmemd\x6Dp" nocase
        $dotnet = /\bcreated\x75mp(\.exe)?["']?\s/ nocase
    condition:
        not $program at 0 and (
            ($process1 and ($library or $function or all of ($leaks*))) or
            ($process2 and $dotnet)
        )
}

rule script_records_the_keyboard {
    meta:
        description = "A script that writes down every key that you press"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        // Is this key down right now? Many scripts want to know that. But only a few also turn the
        // keys into letters. This is how PowerShell calls a function of Windows, so a program in
        // another language doesn't match.
        $key = /(\]|\$\w{1,40})::GetAsyncKeySt\x61te\(/ nocase
        $state = /(\]|\$\w{1,40})::GetKeyboardSt\x61te\(/ nocase
        $letter = /(\]|\$\w{1,40})::ToUnic\x6Fde(Ex)?\(/ nocase
    condition:
        all of them
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Windows asks the user before a program gets the rights of an administrator. But a few programs
// that belong to Windows get them without a question, and some of those look into a part of the
// registry that every program can change. Attackers put their own command there.

rule script_gets_all_rights {
    meta:
        description = "A script that becomes administrator without asking you"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        // fodhelper.exe and computerdefaults.exe open the settings. Nobody else needs to change
        // what that means.
        $settings = "ms-settings\\sh\x65ll\\open\\command" nocase
        $console1 = "mscfile\\sh\x65ll\\open\\command" nocase
        $console2 = "event\x76wr" nocase
        $folder1 = "Folder\\sh\x65ll\\open\\command" nocase
        $folder2 = "exefile\\sh\x65ll\\runas\\command" nocase
        $backup = "sdc\x6Ct" nocase
        $store1 = "AppX82a6gwre4fdg3bt635tn5ctqjf8m\x73dd2" nocase
        $store2 = "wsres\x65t" nocase
        // Some parts of Windows do things as administrator for everybody who asks. These are their
        // numbers.
        $helper = "Elevation:Administrator!n\x65w:" nocase
        $helper1 = "3E5FC7F9-9A51-4367-9063-A120244FB\x45C7" nocase
        $helper2 = "D2E7041B-2927-42fb-8E9F-7CE93B6DC\x3937" nocase
        $helper3 = "E9495B87-D950-4AB5-87A5-FF6D70BF3\x4590" nocase
    condition:
        not $program at 0 and (
            $settings or
            ($console1 and $console2) or
            ($backup and any of ($folder*)) or
            ($store1 and $store2) or
            ($helper and ($helper1 or $helper2 or $helper3))
        )
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Ransomware encrypts all files and wants money for the key. Before that, it removes everything
// that could bring the files back without it.

rule script_removes_backups {
    meta:
        description = "A script that removes the copies that Windows keeps of your files"
        ice_about = "scripts"
    strings:
        $program = "MZ"
        $copies1 = "delete sh\x61dows /all" nocase
        $copies2 = "delete sh\x61dows /quiet" nocase
        $copies3 = "delete sh\x61dows all" nocase
        $copies4 = "shadowcopy del\x65te" nocase
        $list1 = "wbadmin delete cat\x61log" nocase
        $list2 = "wbadmin.exe delete cat\x61log" nocase
        $system = "delete systemstateb\x61ckup" nocase
    condition:
        not $program at 0 and any of ($copies*, $list*, $system)
}

// A script that frees some space on the disk does one of these things, but not both.
rule script_prepares_ransomware {
    meta:
        description = "A script that removes your backups and turns off the repair of Windows, like ransomware"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        $copies1 = "delete sh\x61dows" nocase
        $copies2 = "shadowcopy del\x65te" nocase
        $list1 = "wbadmin delete cat\x61log" nocase
        $list2 = "wbadmin.exe delete cat\x61log" nocase
        $system = "delete systemstateb\x61ckup" nocase
        $repair1 = "recoveryenabled n\x6F" nocase
        $repair2 = "bootstatuspolicy ignoreallf\x61ilures" nocase
    condition:
        not $program at 0 and any of ($copies*, $list*, $system) and any of ($repair*)
}

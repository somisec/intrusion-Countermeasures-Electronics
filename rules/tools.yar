// SPDX-License-Identifier: GPL-3.0-or-later

rule mimikatz {
    meta:
        description = "Mimikatz, a program that steals passwords from the memory of Windows"
        ice_verdict = "malicious"
    strings:
        $name = "mimik\x61tz" nocase ascii wide
        $author = "gentilk\x69wi" nocase ascii wide
        $motto = "A La Vie, A L'Am\x6Fur" ascii wide
        $module1 = "sekurls\x61" ascii wide
        $module2 = "lsadum\x70" ascii wide
    condition:
        // MZ: the start of every Windows program. A text about it is harmless.
        uint16(0) == 0x5A4D and filesize < 20MB and 3 of them
}

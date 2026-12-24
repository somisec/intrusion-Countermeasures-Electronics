// SPDX-License-Identifier: GPL-3.0-or-later

rule mimikatz {
    meta:
        description = "Mimikatz, a program that steals passwords from the memory of Windows"
        ice_verdict = "malicious"
    strings:
        // The start of every Windows program. A text about Mimikatz is harmless.
        $program = "MZ"
        $text1 = "mimik\x61tz" nocase ascii wide
        $text2 = "gentilk\x69wi" nocase ascii wide // the author
        $text3 = "A La Vie, A L'Am\x6Fur" ascii wide
        $text4 = "sekurls\x61" ascii wide
        $text5 = "lsadum\x70" ascii wide
    condition:
        $program at 0 and 3 of ($text*)
}

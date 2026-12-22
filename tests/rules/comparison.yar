// SPDX-License-Identifier: GPL-3.0-or-later

// Rules that match many ordinary files. GitHub scans real folders with them, once with
// each engine, and the results have to be the same. They use every part of the language
// that both engines know.

rule a_program {
    condition:
        uint16(0) == 0x5A4D and uint16be(0) == 0x4D5A and filesize > 1KB
}

rule mentions_microsoft {
    strings:
        $a = "microsoft" nocase
        $b = "microsoft" nocase wide
    condition:
        #a > 2 or #b > 2
}

rule has_a_version {
    strings:
        $a = "FileVersion" wide fullword
        $b = "ProductVersion" wide fullword
        $c = "OriginalFilename" wide ascii
    condition:
        2 of them
}

rule dos_message_in_the_usual_place {
    strings:
        $a = "This program cannot be run in DOS mode"
    condition:
        $a in (64..128) and not $a at 77
}

rule function_start {
    strings:
        // push rbp; mov rbp, rsp and the same with some unknown bytes
        $a = { 55 48 8B EC }
        $b = { 48 89 5C 24 ?? 48 89 [2] ?? 57 48 8? EC }
    condition:
        any of them and #b < 1000
}

rule text_about_errors {
    strings:
        $a = "error" nocase fullword
        $b = "failed" nocase fullword
        $c = "exception" nocase
    condition:
        uint16(0) != 0x5A4D and all of them
}

rule no_vowels {
    strings:
        $a = "a" nocase
        $e = "e" nocase
        $i = "i" nocase
        $o = "o" nocase
        $u = "u" nocase
    condition:
        filesize > 0 and none of them
}

rule numbers_behind_the_end {
    condition:
        uint32(60) > 0x7FFFFFFF or (uint8be(4000) == 0 and filesize < 10KB)
}

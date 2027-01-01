// SPDX-License-Identifier: GPL-3.0-or-later

rule powershell_hidden_command {
    meta:
        description = "A PowerShell command that tries not to be seen"
        ice_about = "scripts"
    strings:
        // "wide" also finds it in shortcuts, which store text in that form.
        $powershell = "powersh\x65ll" nocase ascii wide
        $option1 = " -n\x6Fp " nocase ascii wide
        $option2 = " -n\x6Fni " nocase ascii wide
        $option3 = " -w h\x69dden " nocase ascii wide
        $option4 = " -ep byp\x61ss " nocase ascii wide
        $option5 = " -exec byp\x61ss " nocase ascii wide
        $option6 = " -\x65nc " nocase ascii wide
        // Three of them in one command. That counts in a file of any size.
        $command = /powersh\x65ll[^\r\n]{0,20} -(nop|noni|w hidden|ep bypass|exec bypass|enc) ([^\r\n]{0,20} )?-(nop|noni|w hidden|ep bypass|exec bypass|enc) ([^\r\n]{0,20} )?-(nop|noni|w hidden|ep bypass|exec bypass|enc) / nocase ascii wide
    condition:
        $command or (filesize < 10MB and $powershell and 3 of ($option*))
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Commands that open a connection to somebody else and then do what that person
// types. Attackers use them right after they get into a computer. They are also
// in many write-ups and courses about hacking, where they do no harm.

rule reverse_shell {
    meta:
        description = "A command that gives somebody else control of a computer"
    strings:
        $bash1 = "sh -i >& /d\x65v/tcp/"
        $bash2 = "exec 5<>/d\x65v/tcp/"
        $netcat1 = "nc -\x65 /bin/sh"
        $netcat2 = "nc -\x65 /bin/bash"
        $netcat3 = "nc.exe -\x65 cmd" nocase
        $pipe = "mkfifo /tmp/f;c\x61t /tmp/f|"
        $python = "os.dup2(s.fil\x65no(),0)"
        $powershell = "(i\x65x $data 2>&1" nocase
    condition:
        filesize < 10MB and any of them
}

rule powershell_hidden_command {
    meta:
        description = "A PowerShell command that tries not to be seen"
    strings:
        // "wide" also finds it in shortcuts, which store text in that form.
        $powershell = "powersh\x65ll" nocase ascii wide
        $option1 = " -n\x6Fp " nocase ascii wide
        $option2 = " -n\x6Fni " nocase ascii wide
        $option3 = " -w h\x69dden " nocase ascii wide
        $option4 = " -ep byp\x61ss " nocase ascii wide
        $option5 = " -exec byp\x61ss " nocase ascii wide
        $option6 = " -\x65nc " nocase ascii wide
    condition:
        filesize < 10MB and $powershell and 3 of ($option*)
}

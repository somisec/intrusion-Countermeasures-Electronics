// SPDX-License-Identifier: GPL-3.0-or-later

// Commands that open a connection to somebody else and then do what that person
// types. Attackers use them right after they get into a computer. They are also
// in many write-ups and courses about hacking, where they do no harm.

rule reverse_shell {
    meta:
        description = "A command that gives somebody else control of a computer"
        ice_about = "scripts"
        ice_when_running = "malicious"
    strings:
        $bash1 = "sh -i >& /d\x65v/tcp/"
        $bash2 = "exec 5<>/d\x65v/tcp/"
        $netcat1 = "nc -\x65 /bin/sh"
        $netcat2 = "nc -\x65 /bin/bash"
        $netcat3 = "nc.exe -\x65 cmd" nocase
        $pipe = "mkfifo /tmp/f;c\x61t /tmp/f|"
        $python = "os.dup2(s.fil\x65no(),0)"
        $powershell = "(i\x65x $data 2>&1" nocase
        // Sends everything a command prints to the other side, in many languages.
        $redirect = "<&3 >&3 2\x3E&3"
    condition:
        any of them
}

// The same in PowerShell, as most people write it: a connection, and something that runs each line
// that comes through it.
rule powershell_reverse_shell {
    meta:
        description = "A PowerShell script that does what somebody else types"
        ice_about = "scripts"
        ice_when_running = "malicious"
    strings:
        $connect = "Net.Sockets.TCPCl\x69ent" nocase
        $stream = "GetStr\x65am" nocase
        $run1 = "Invoke-Expr\x65ssion" nocase
        $run2 = "i\x65x " nocase
        $run3 = "Create().AddScr\x69pt(" nocase
        $answer1 = "2\x3E&1" nocase
        $answer2 = "Out-Str\x69ng" nocase
    condition:
        filesize < 100KB and $connect and $stream and any of ($run*) and all of ($answer*)
}

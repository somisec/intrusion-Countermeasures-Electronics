// SPDX-License-Identifier: GPL-3.0-or-later

// Scripts that look for the passwords of the user. There are more of these in yara-x/passwords.yar.

// Mimikatz can read every password that Windows has in its memory. These are its commands.
rule script_runs_mimikatz {
    meta:
        description = "A command for Mimikatz, which steals passwords from the memory of Windows"
        ice_about = "scripts"
        ice_when_running = "malicious"
    strings:
        $program = "MZ"
        $command1 = "sekurlsa::logonp\x61sswords" nocase
        $command2 = "sekurlsa::\x70th" nocase
        $command3 = "lsadump::\x73am" nocase
        $command4 = "lsadump::dcs\x79nc" nocase
        $command5 = "kerberos::g\x6Flden" nocase
    condition:
        not $program at 0 and any of ($command*)
}

rule script_sends_passwords_away {
    meta:
        description = "A script that collects your saved passwords and sends them to somebody"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        // Where browsers keep passwords, and how Windows shows the one of a wireless network
        $passwords1 = "Login D\x61ta" nocase
        $passwords2 = "logins.js\x6Fn" nocase
        $passwords3 = "key4.d\x62" nocase
        $passwords4 = "key=cle\x61r" nocase
        // Places that take files and messages from everybody
        $place1 = "discord.com/api/w\x65bhooks" nocase
        $place2 = "discordapp.com/api/w\x65bhooks" nocase
        $place3 = "api.telegram.org/b\x6Ft" nocase
        $place4 = "transf\x65r.sh" nocase
        $place5 = "content.dropboxapi.com/2/files/upl\x6Fad" nocase
        $place6 = "webhook.s\x69te" nocase
        $place7 = "api.gofile.io" nocase
    condition:
        not $program at 0 and any of ($passwords*) and any of ($place*)
}

// There are a few password managers for PowerShell that do this as well.
rule script_decrypts_browser_passwords {
    meta:
        description = "A script that decrypts the passwords that your browser has saved"
        ice_about = "scripts"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        $file = "Login D\x61ta" nocase
        $key = "encrypted_k\x65y" nocase
        $decrypt1 = "ProtectedD\x61ta" nocase
        $decrypt2 = "CryptUnprot\x65ct" nocase
    condition:
        not $program at 0 and $file and $key and any of ($decrypt*)
}

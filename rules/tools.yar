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

// Famous collections of scripts for attacks. Some of them are for people who test the security of a
// company, but attackers take the same ones. Only the script that brings such a command along
// matches, and not a text or a list that names it.
rule attack_tool_for_powershell {
    meta:
        description = "A PowerShell tool for attacks on computers and networks"
        ice_about = "scripts"
        ice_when_running = "malicious"
    strings:
        $credentials1 = "function Invoke-Mimik\x61tz" nocase
        $credentials2 = "function Invoke-Kerber\x6Fast" nocase
        $credentials3 = "function Invoke-PowerD\x75mp" nocase
        $credentials4 = "function Invoke-NinjaC\x6Fpy" nocase
        $credentials5 = "function Get-GPPPassw\x6Frd" nocase
        $credentials6 = "function Get-Keystr\x6Fkes" nocase
        $credentials7 = "function Invoke-Inve\x69gh" nocase
        $memory1 = "function Invoke-ReflectivePEInj\x65ction" nocase
        $memory2 = "function Invoke-Sh\x65llcode" nocase
        $memory3 = "function Invoke-DllInj\x65ction" nocase
        $memory4 = "function Invoke-PSInj\x65ct" nocase
        $rights1 = "function Invoke-TokenManip\x75lation" nocase
        $rights2 = "function Invoke-BypassU\x41C" nocase
        $rights3 = "function Invoke-PsUAC\x6De" nocase
        $rights4 = "function Invoke-AllCh\x65cks" nocase
        $rights5 = "function Invoke-PrivescA\x75dit" nocase
        $network1 = "function Invoke-BloodH\x6Fund" nocase
        $network2 = "function Invoke-UserH\x75nter" nocase
        $network3 = "function Invoke-SMBEx\x65c" nocase
        $network4 = "function Invoke-WMIEx\x65c" nocase
        $network5 = "function Invoke-DomainPasswordSpr\x61y" nocase
        $shell1 = "function Invoke-PowerShellT\x63p" nocase
        $shell2 = "function Invoke-PowerShellU\x64p" nocase
        $shell3 = "function Invoke-ConPtySh\x65ll" nocase
        $shell4 = "function powerc\x61t" nocase
        $shell5 = "function Invoke-Emp\x69re" nocase
    condition:
        any of them
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Scripts that first make sure that nobody watches them. Windows shows every script to the
// antivirus before it runs, and many attacks start with a little one that ends this. After that,
// the antivirus doesn't see anything anymore. So this first step is the one to catch.
//
// PowerShell itself has some of these words in it, and so do other antivirus programs. That's why
// these rules don't look at programs.

rule script_blinds_the_antivirus {
    meta:
        description = "A script that stops Windows from showing scripts to the antivirus"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        // PowerShell remembers in a hidden field that the antivirus doesn't work. Then it doesn't
        // ask anymore.
        $class = "AmsiU\x74ils" nocase
        $field1 = "amsiInitF\x61iled" nocase
        $field2 = "amsiCont\x65xt" nocase
        $field3 = "amsiSess\x69on" nocase
        $hidden = "NonPublic" nocase
        // The old script languages have a switch for it in the registry.
        $switch1 = "Windows Script\\Sett\x69ngs" nocase
        $switch2 = "AmsiEn\x61ble" nocase
    condition:
        not $program at 0 and
        (($class and $hidden and any of ($field*)) or ($switch1 and $switch2))
}

rule script_blinds_the_event_log {
    meta:
        description = "A script that stops Windows from writing down what scripts do"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        $hidden = "NonPublic" nocase
        $provider1 = "PSEtwLogProv\x69der" nocase
        $provider2 = "etwProv\x69der" nocase
        $settings = "cachedGroupPolicyS\x65ttings" nocase
    condition:
        not $program at 0 and $hidden and (($provider1 and $provider2) or $settings)
}

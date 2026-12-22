// SPDX-License-Identifier: GPL-3.0-or-later

// Tricks that get a web shell past the rules in php.yar. These rules need regular
// expressions, so only YARA-X can run them.

// PHP can glue the name of a function together from pieces of text, and then call it.
// A rule that looks for the whole name doesn't see that. Harmless programs have no
// reason to do it, so this rule looks for the trick itself.
rule php_glued_function_name {
    meta:
        description = "PHP code that hides the name of a function by gluing it together from pieces"
    strings:
        // The last piece of a name in brackets, and then the bracket of the call.
        $call = /['"] ?\. ?['"]\w{1,12}['"] ?\) ?\(['"$@]/
        // A variable that gets the first two pieces, to be called later.
        $variable = /\$\w{1,40} ?= ?['"][a-z_]{1,12}['"] ?\. ?['"][a-z_]/ nocase
        $input = /\$_(GET|POST|REQUEST|COOKIE)\b/
    condition:
        filesize < 1MB and ($call or ($variable and $input))
}

// Blanks and comments between a function and its command change nothing for PHP. But
// they are enough to get past a rule that looks for one exact text.
rule php_web_shell_with_gaps {
    meta:
        description = "PHP code that runs whatever somebody sends to a web page, with gaps in between"
    strings:
        $before = /\b(system|shell_exec|exec|passthru|popen|proc_open|eval|assert)(\s|\/\*[^*]{0,200}\*\/){1,20}\(\s{0,20}@?\$_(GET|POST|REQUEST|COOKIE)\s?\[/ nocase
        $after = /\b(system|shell_exec|exec|passthru|popen|proc_open|eval|assert)\((\s{1,20}@?|@)\$_(GET|POST|REQUEST|COOKIE)\s?\[/ nocase
    condition:
        filesize < 10MB and any of them
}

// The shortest web shells don't name any function. The attacker sends the name too.
rule php_function_from_web_page {
    meta:
        description = "PHP code that runs any function that somebody names in a web page"
    strings:
        $call = /\$_(GET|POST|REQUEST|COOKIE)\[[^\]]{1,40}\] ?\(/
    condition:
        filesize < 10MB and $call
}

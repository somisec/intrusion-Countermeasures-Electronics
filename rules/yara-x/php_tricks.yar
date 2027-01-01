// SPDX-License-Identifier: GPL-3.0-or-later

// Tricks that get a web shell past the rules in php.yar. These rules need regular
// expressions, so only YARA-X can run them.
//
// Where a rule looks for two things, they count in a file of any size if one comes right
// after the other. Further apart, they only count in small files.
//
// A pattern must not have a gap like .{0,100} in it. A file that is full of its beginning
// would keep ICE busy for minutes, and something could hide behind that.

// One line takes the command from the web page, and another one runs it.
rule php_command_from_web_page {
    meta:
        description = "PHP code that takes a command from a web page and runs it"
        ice_about = "scripts"
    strings:
        $input = /\$_(GET|POST|REQUEST)\[['"]cmd['"]\]/
        $run = /(system|exec|passthru|popen|proc_open)\(\$cmd/ nocase
        $both = /\$_(GET|POST|REQUEST)\[['"]cmd['"]\][\s;)]{1,20}(echo |print |\$\w{1,20} ?= ?)?@?(shell_exec|system|exec|passthru|popen|proc_open)\(\$cmd/ nocase
    condition:
        $both or (filesize < 20KB and $input and $run)
}

// PHP can glue the name of a function together from pieces of text, and then call it.
// A rule that looks for the whole name doesn't see that. Harmless programs have no
// reason to do it, so this rule looks for the trick itself.
rule php_glued_function_name {
    meta:
        description = "PHP code that hides the name of a function by gluing it together from pieces"
        ice_about = "scripts"
    strings:
        // The last piece of a name in brackets, and then the bracket of the call.
        $call = /['"] ?\. ?['"]\w{1,12}['"] ?\) ?\(['"$@]/
        // A variable that gets the first two pieces, to be called later.
        $variable = /\$\w{1,40} ?= ?['"][a-z_]{1,12}['"] ?\. ?['"][a-z_]/ nocase
        $input = /\$_(GET|POST|REQUEST|COOKIE)\b/
        // The next line calls it, with something from the web page.
        $both1 = /['"] ?\. ?['"][a-z_]{1,12}['"][\s;)]{1,20}(echo |print |\$\w{1,20} ?= ?)?@?\$\w{1,40} ?\( ?@?\$_(GET|POST|REQUEST|COOKIE)\b/ nocase
        // Or the line before takes something from the web page.
        $both2 = /\$_(GET|POST|REQUEST|COOKIE)\[['"]?\w{1,20}['"]?\][\s;)]{1,20}\$\w{1,40} ?= ?['"][a-z_]{1,12}['"] ?\. ?['"][a-z_]/ nocase
    condition:
        $call or $both1 or $both2 or (filesize < 1MB and $variable and $input)
}

// Blanks and comments between a function and its command change nothing for PHP. But
// they are enough to get past a rule that looks for one exact text.
rule php_web_shell_with_gaps {
    meta:
        description = "PHP code that runs whatever somebody sends to a web page, with gaps in between"
        ice_about = "scripts"
    strings:
        $before = /\b(system|shell_exec|exec|passthru|popen|proc_open|eval|assert)(\s|\/\*[^*]{0,200}\*\/){1,20}\(\s{0,20}@?\$_(GET|POST|REQUEST|COOKIE)\s?\[/ nocase
        $after = /\b(system|shell_exec|exec|passthru|popen|proc_open|eval|assert)\((\s{1,20}@?|@)\$_(GET|POST|REQUEST|COOKIE)\s?\[/ nocase
    condition:
        any of them
}

// The shortest web shells don't name any function. The attacker sends the name too.
rule php_function_from_web_page {
    meta:
        description = "PHP code that runs any function that somebody names in a web page"
        ice_about = "scripts"
    strings:
        $call = /\$_(GET|POST|REQUEST|COOKIE)\[['"$]?[\w.-]{1,20}['"]?\] ?\(/
    condition:
        $call
}

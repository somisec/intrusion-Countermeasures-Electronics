// SPDX-License-Identifier: GPL-3.0-or-later

// PHP code that attackers leave behind on a web server, so they can come back.

rule php_web_shell {
    meta:
        description = "PHP code that runs whatever somebody sends to a web page"
    strings:
        $system1 = "syst\x65m($_GET" nocase
        $system2 = "syst\x65m($_POST" nocase
        $system3 = "syst\x65m($_REQUEST" nocase
        $system4 = "syst\x65m($_COOKIE" nocase
        $passthru1 = "passthr\x75($_GET" nocase
        $passthru2 = "passthr\x75($_POST" nocase
        $passthru3 = "passthr\x75($_REQUEST" nocase
        $passthru4 = "passthr\x75($_COOKIE" nocase
        // shell_exec( ends with the same letters, so these find it too.
        $exec1 = "ex\x65c($_GET" nocase
        $exec2 = "ex\x65c($_POST" nocase
        $exec3 = "ex\x65c($_REQUEST" nocase
        $exec4 = "ex\x65c($_COOKIE" nocase
        $popen1 = "pop\x65n($_GET" nocase
        $popen2 = "pop\x65n($_POST" nocase
        $popen3 = "pop\x65n($_REQUEST" nocase
        $eval1 = "\x65val($_GET" nocase
        $eval2 = "\x65val($_POST" nocase
        $eval3 = "\x65val($_REQUEST" nocase
        $eval4 = "\x65val($_COOKIE" nocase
        $assert1 = "ass\x65rt($_GET" nocase
        $assert2 = "ass\x65rt($_POST" nocase
        $assert3 = "ass\x65rt($_REQUEST" nocase
        // In PHP, text between backticks is a command as well.
        $backtick1 = "`$_G\x45T["
        $backtick2 = "`$_P\x4FST["
        $backtick3 = "`$_R\x45QUEST["
    condition:
        filesize < 10MB and any of them
}

// The same with a step in between: one line takes the command from the web page,
// and another one runs it. A large program can have both parts without any
// connection, so this rule only looks at small files.
rule php_command_from_web_page {
    meta:
        description = "PHP code that takes a command from a web page and runs it"
    strings:
        $input1 = "$_G\x45T['cmd']"
        $input2 = "$_G\x45T[\"cmd\"]"
        $input3 = "$_P\x4FST['cmd']"
        $input4 = "$_P\x4FST[\"cmd\"]"
        $input5 = "$_R\x45QUEST['cmd']"
        $input6 = "$_R\x45QUEST[\"cmd\"]"
        $run1 = "syst\x65m($cmd" nocase
        $run2 = "ex\x65c($cmd" nocase
        $run3 = "passthr\x75($cmd" nocase
        $run4 = "pop\x65n($cmd" nocase
        $run5 = "proc_op\x65n($cmd" nocase
    condition:
        filesize < 20KB and any of ($input*) and any of ($run*)
}

rule php_hidden_code {
    meta:
        description = "PHP code that hides what it does"
    strings:
        $base64 = "\x65val(base64_decode(" nocase
        $inflate = "\x65val(gzinflate(" nocase
        $uncompress = "\x65val(gzuncompress(" nocase
        $rot13 = "\x65val(str_rot13(" nocase
        $assert = "ass\x65rt(base64_decode(" nocase
    condition:
        filesize < 10MB and any of them
}

rule php_reverse_shell {
    meta:
        description = "PHP code that gives somebody else control of the server"
    strings:
        $connect = "fsockop\x65n(" nocase
        $run = "proc_op\x65n(" nocase
        $shell1 = "/bin/sh \x2Di"
        $shell2 = "/bin/bash \x2Di"
        // Sends everything the command prints to the other side.
        $redirect = "<&3 >&3 2\x3E&3"
    condition:
        filesize < 10MB and $connect and ($redirect or ($run and any of ($shell*)))
}

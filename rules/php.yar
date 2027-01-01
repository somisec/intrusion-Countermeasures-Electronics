// SPDX-License-Identifier: GPL-3.0-or-later

// PHP code that attackers leave behind on a web server, so they can come back.
//
// Anybody can make a file larger, for example with a long comment. So a sign that is
// clear enough counts in files of any size. Weak signs only count together, and only in
// small files: a large one can have both without any connection.

rule php_web_shell {
    meta:
        description = "PHP code that runs whatever somebody sends to a web page"
        ice_about = "scripts"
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
        // In PHP, text between backticks is a command as well. Many explanations also put
        // code between backticks, so these look at what comes before.
        $backtick1 = "=`$_G\x45T["
        $backtick2 = "=`$_P\x4FST["
        $backtick3 = "=`$_R\x45QUEST["
        $backtick4 = "= `$_G\x45T["
        $backtick5 = "= `$_P\x4FST["
        $backtick6 = "= `$_R\x45QUEST["
        $backtick7 = "echo `$_G\x45T["
        $backtick8 = "echo `$_P\x4FST["
        $backtick9 = "echo `$_R\x45QUEST["
    condition:
        any of them
}

rule php_hidden_code {
    meta:
        description = "PHP code that hides what it does"
        ice_about = "scripts"
    strings:
        $base64 = "\x65val(base64_decode(" nocase
        $inflate = "\x65val(gzinflate(" nocase
        $uncompress = "\x65val(gzuncompress(" nocase
        $rot13 = "\x65val(str_rot13(" nocase
        $assert = "ass\x65rt(base64_decode(" nocase
    condition:
        any of them
}

rule php_reverse_shell {
    meta:
        description = "PHP code that gives somebody else control of the server"
        ice_about = "scripts"
    strings:
        // From the best-known one. Most of the others are copies of it.
        $known = "uname -a; w; id; /bin/sh \x2Di"
        $connect = "fsockop\x65n(" nocase
        $run = "proc_op\x65n(" nocase
        $shell1 = "/bin/sh \x2Di"
        $shell2 = "/bin/bash \x2Di"
    condition:
        $known or (filesize < 10MB and $connect and $run and any of ($shell*))
}

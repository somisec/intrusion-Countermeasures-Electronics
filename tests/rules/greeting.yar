// The string says "hello ...", but \x65 instead of e keeps this file itself from
// matching the rule.
rule greeting {
    meta:
        description = "A friendly greeting"
    strings:
        $hello = "h\x65llo from a harmless test file"
    condition:
        $hello at 0
}

// The quote at the end of the string is missing on purpose.
rule broken {
    strings:
        $text = "hello
    condition:
        $text
}

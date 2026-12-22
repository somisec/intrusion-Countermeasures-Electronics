# Rules

ICE builds the rules in this folder into `ice.exe`. A mistake in one of them stops the build.

They are written in the [YARA language](https://virustotal.github.io/yara-x/docs/writing_rules/anatomy-of-a-rule/), which most security tools understand:

```
rule php_hidden_code {
    meta:
        description = "PHP code that hides what it does"
        ice_verdict = "suspicious"
    strings:
        $base64 = "\x65val(base64_decode(" nocase
        $inflate = "\x65val(gzinflate(" nocase
    condition:
        filesize < 10MB and any of them
}
```

## What a rule needs here

- **A description** that tells a normal user what was found.
- **A verdict.** `suspicious` is the default. Only use `malicious` if a harmless file can't match, because ICE offers to move those files.
- **A size limit**, such as `filesize < 10MB`. A virtual disk is one huge file with thousands of others in it, and pieces of unrelated ones could add up to a finding. Rules never look at files over 64 MB.
- **Two tests** in `tests/builtin_rules_test.cpp`: one text that it has to find, and one that looks similar but is harmless.
- **One letter as a number** in every string that looks like malware, such as `\x65` for `e`. The string stays the same, but ICE and other antivirus programs don't react to the rule file.
- **Your own work, or a licence that fits.** ICE uses the GPL-3.0, and not every public rule may be used with it.

## What ICE understands

| Part | Supported | Not yet |
| --- | --- | --- |
| Text | `nocase`, `ascii`, `wide`, `fullword` | `xor`, `base64`, regular expressions |
| Hex bytes | `4D`, `4?`, `??`, `[4]` | `[2-4]`, `(4D \| 5A)`, `~4D` |
| Conditions | `and`, `or`, `not`, `any of`, `all of`, `2 of`, `at`, `in`, `#a`, `filesize`, `uint16(0)` | `for`, modules such as `pe` |

ICE stops with an error if it doesn't understand a rule. It never leaves one out quietly.

Rules mean the same in ICE as in YARA and YARA-X. Tens of thousands of random rules and files gave the same results in all three, with two exceptions:

- If a list names a string twice, as in `2 of ($a, $a)`, ICE and YARA-X count it once. The original YARA counts it twice.
- Hex bytes need at least one complete byte in ICE. `{ 4? ?1 }` isn't enough to search for.

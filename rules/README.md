# Rules

ICE builds the rules in this folder into `ice-worker.exe`. A mistake in one of them stops the build. The rules for malware families come from other projects, and they are in [third_party/families](../third_party/families/README.md).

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
        any of them
}
```

## What a rule needs here

- **A description** that tells a normal user what was found.
- **A verdict.** `suspicious` is the default. Only use `malicious` if a harmless file can't match, because ICE offers to move those files.
- **`ice_about = "scripts"`** if it finds commands or code, and not a program. In a write-up about hacking, the same words do no harm, so a scan puts all files that can't run into one line.
- **`ice_when_running`** if the rule means something else in a script that is [about to run](../docs/scripts.md). A command from an attack does no harm in a text, but it does when PowerShell runs it. With `malicious`, ICE blocks the script, so there must not be any harmless reason for it. `suspicious` lets it run and tells the user. `clean` means that the rule says nothing about such a script.
- **No size limit for a clear sign.** With `filesize < 10MB`, an attacker only has to add 10 MB of nothing to a file, and the rule doesn't look at it anymore.
- **A size limit for signs that only count together**, such as `filesize < 10MB and $connect and $run`. An archive can have thousands of files in it, and pieces of unrelated ones would add up to a finding. If the signs come right after each other in real malware, also write one pattern for all of them, without a limit.
- **`ice_in_large_files = "clean"`** instead of that limit, if the rule also looks at scripts that are about to run. ICE ignores it in files over 10 MB, such as the disk of a virtual machine. But a running script has no limit, so nobody gets away with 10 MB of useless letters in it.
- **No gaps in regular expressions**, such as `.{0,100}`. Somebody could fill a file with the start of such a pattern, and the rule would need minutes for it. Write down what is allowed in between, for example `\s{1,20}`.
- **Two tests**, in `tests/script_rules_test.cpp` for running scripts and in `tests/builtin_rules_test.cpp` for everything else: one text that it has to find, and one that looks similar but is harmless.
- **One letter as a number** in every string that looks like malware, such as `\x65` for `e`. The string stays the same, but ICE and other antivirus programs don't react to the rule file.
- **Your own work, or a licence that fits.** ICE uses the GPL-3.0, and not every public rule may be used with it.

## What ICE understands

ICE runs the rules with [YARA-X](https://virustotal.github.io/yara-x/), which knows the whole YARA language. Two things are left out on purpose:

- **Modules that read the inside of a file**, such as `pe`. Hostile files attack exactly this kind of code, so it had to wait for the [sandbox](../docs/sandbox.md). Now it can come later in stage 3. `hash`, `math`, `string` and `time` work.
- **`include`**, because a rule file from somebody else could use it to read other files on your PC.

ICE stops with an error if it can't use a rule. It never leaves one out quietly.

### Files over 64 MB

ICE gives YARA-X a file of up to 64 MB in one go. A larger one comes in pieces of 4 MB that overlap a little, so ICE doesn't need more memory for it. One string can still be at the start of the file and another one at the end. But in such a file, a few things are never true:

- everything with `filesize`, `uint16(0)` and the other functions that read numbers
- everything with a module, such as `hash`
- a string that is longer than 64 KB

`$a at 0` works. So write `$program = "MZ"` and `$program at 0` instead of `uint16(0) == 0x5A4D`. ICE's own engine doesn't have this problem.

If the rules need more than a minute for a file, plus one second for every 4 MB, ICE stops and reports the file as suspicious. No normal file takes that long.

### ICE's own engine

ICE also has an engine of its own. It shows how such a thing works, and it checks YARA-X: both have to find the same. You can compare them yourself:

```powershell
.\ice.exe scan C:\Windows\System32
.\ice.exe scan C:\Windows\System32 --engine ice
```

It knows the most common part of the language:

| Part | Both engines | Only YARA-X |
| --- | --- | --- |
| Text | `nocase`, `ascii`, `wide`, `fullword` | `xor`, `base64`, regular expressions |
| Hex bytes | `4D`, `4?`, `??`, `[4]` | `[2-4]`, `(4D \| 5A)`, `~4D` |
| Conditions | `and`, `or`, `not`, `any of`, `all of`, `2 of`, `at`, `in`, `#a`, `filesize`, `uint16(0)` | `for`, modules, everything else |

A rule for both engines goes into this folder. A rule that needs YARA-X goes into `yara-x`, and ICE's own engine leaves it out.

Every push compares the engines on thousands of random rules, and on real files from Windows. There are three known differences:

- Hex bytes need at least one complete byte in ICE's own engine. `{ 4? ?1 }` isn't enough to search for.
- YARA-X 1.25 has a [bug](https://github.com/VirusTotal/yara-x/pull/952) with numbers behind the end of a file. It is already fixed in its source code.
- The original YARA counts a string twice if a list names it twice, as in `2 of ($a, $a)`. ICE and YARA-X count it once.

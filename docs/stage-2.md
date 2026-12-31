# Stage 2: recognise malware that has changed

A list of hashes only knows exact copies. Change one byte, and stage 1 doesn't recognise the malware anymore. ICE 0.2 looks for patterns inside a file. This page explains how that works, how it was attacked and what it misses.

## What happens to a file

```mermaid
flowchart LR
    read["Read the file once,<br>piece by piece"] --> hash["Is its hash<br>on a list?"]
    read --> all["All files: 11 rules,<br>most of them for scripts"]
    read --> type["What is it, going<br>by its first bytes?"]
    type --> program["Programs: rules for<br>malware families"]
    type --> name["Does the name<br>hide a program?"]
    hash --> judge["Is it a genuine part of Windows,<br>or does the user trust it?"]
    all --> judge
    program --> judge
    name --> judge
```

| Choice | Reason |
| --- | --- |
| Rules in the YARA language | Most security tools understand it, so there are thousands of rules already |
| Two engines that run them | ICE's own engine shows how such a thing works. YARA-X knows the whole language. Every push compares the two, and that has even shown a mistake in YARA-X |
| Rules for malware families from [Malpedia and ReversingLabs](../third_party/families/README.md) | They have the samples and years of experience. Real malware must never get into this repository, so its authors could hardly write such rules |
| Those rules only look at programs | They know machine code, and there is none in other files. If they looked at everything, a scan would take six times as long |
| They are compiled when ICE is built | That takes two seconds and 150 MB. ICE only has to load the result, and it does that when it comes to the first program |
| Files of any size, the large ones in pieces | An attacker can add as many useless bytes to a file as they want |
| "Suspicious" next to "malicious" | A rule can be wrong. ICE only offers to move a file if a harmless one can hardly match |
| Look at the first bytes of a file | The name is up to whoever made the file |

## Attacks

Every row is an automated test, except for the one with UPX.

| Attack | What happens |
| --- | --- |
| Change a part of the malware | ICE finds it, as long as enough of the code stays that the rule knows |
| Add hundreds of megabytes to a file | ICE reads all of it. In a program, the pieces of code can even be far away from each other |
| Change a clean file, and put back its size and all of its dates | ICE notices, because Windows gives every change a number |
| Call a program `holiday.jpg` or `invoice.pdf.exe` | ICE says what is wrong with the name |
| Do the same with a copy of a program that belongs to Windows | ICE reports it too, although Microsoft's signature is fine |
| Glue the name of a PHP function together, such as `'sys'.'tem'` | ICE knows the usual ways to do that. Somebody can still come up with others |
| Make a file that keeps the rules busy for hours | ICE stops after a minute, or later if the file is large, and calls it suspicious |
| Share a file with rules that reads other files on the PC | ICE doesn't allow `include` |
| Disguise the texts and the code with XOR | **The attack works** |
| Pack the program with UPX | **The attack works** |

### The attack that works

A harmless program shows it. It only prints four names, and one of them is "mimikatz". It also has the code from the rule for Lumma in it, but as data that never runs. There are three versions, and all of them print the same:

| Version | Rule for Mimikatz | Rule for Lumma |
| --- | --- | --- |
| As it is | Found | Found |
| Every byte of the texts and the code changed with XOR and the same number | Not found | Not found |
| Packed with [UPX](https://upx.github.io/) | Not found | Not found |
| Packed, and then unpacked again | Found | Found |

XOR needs a single line of code: the program turns each byte back when it needs it. UPX is free, and takes a single command. It squeezes the whole program and adds a small piece of code that unpacks it in memory. Many harmless programs use it as well.

A rule can try all 255 numbers for XOR. But with a second number, that is over too. So better rules aren't the answer. Stage 3 looks at how a program is built, and packed ones look odd. Stage 4 looks at what runs, and then the disguise is gone.

## False alarms

These files are harmless, so every report is a mistake:

| Files | Reports |
| --- | --- |
| 101,400 files (58.2 GB) that belong to programs on GitHub's Windows machine, such as Windows itself, Visual Studio, Git and Android's tools | Two of the 1,945 rules for malware families were wrong. One found `libintl-8.dll` from Git, and the other one `ucrtbased.dll` from Visual Studio. Both rules are gone |
| The names of all 1,265,371 files on the same machine, and the first bytes of 206,834 with the name of a document, a picture or an archive | None |
| 148,797 files from 12 projects in PHP | One. It's a test that has code from an attack in it on purpose |

The rules also ran on a PC that somebody uses every day. On 26 December 2026, they called 10 of 581,445 files suspicious. That PC has write-ups about hacking on it, and those contain code from real attacks.

Later, 420,000 programs from other places showed that some more of these rules knew code from libraries that everybody can use. That code [isn't in the rules anymore](../third_party/families/README.md#code-that-everybody-uses).

The [workflow](../.github/workflows/false-alarms.yml) **false alarms** repeats the first test. It has to run whenever somebody imports new rules.

ICE never moves a suspicious file. If you know that a file is harmless, [`ice trust`](../README.md#when-a-list-or-a-rule-is-wrong) ends the report.

## What went wrong

- **The first rules reported Kali Linux.** They searched the disks of virtual machines, and the one of Kali is full of tools for attacks. None of them can run outside of the machine. Now ICE only compares the hash of such a disk, and says so.
- **Defender wanted to remove ICE's tests.** The test for web shells had half of one in it. Now the samples are cut into much smaller pieces, and only come together in memory. Every push also lets Defender scan the source code.
- **A file could hide behind its size.** ICE left out files over 64 MB, to save memory. An attacker could simply have made a file larger. Now ICE reads large files in pieces, and leaves nothing out.
- **A scan needed 0.7 GB of memory.** All 16 threads had a large file in memory at the same time. Now they share a budget.
- **ICE got in the way of other programs.** It locked a file for a moment to see whether somebody writes to it, and a program that wrote to its log all the time failed in 1,911 of 20,000 attempts. Now ICE leaves files alone that have just changed.

## Numbers

| What | Result |
| --- | --- |
| Rules for malware families that find a file with their own pieces of code in it | All 1,943 |
| Speed on programs, for one core of a Linux machine | 130 MB per second, and 830 without the rules for families |
| Speed on all other files | The rules for families change nothing |
| Memory for 20 huge programs at the same time, with 16 threads | 186 MB |
| Memory in the background, while nothing happens | 21 MB, with a list of a million hashes |

How much real malware ICE finds isn't in this table, because nobody has tested that with samples yet. Malpedia has tested its rules: they [found](https://github.com/malpedia/signator-rules) 6,022 of the 6,371 samples that they should be able to find.

More measurements are in [speed](speed.md) and [in the background](background.md).

## What it can't do

- See through packed or encrypted malware
- Find code in .NET programs that no rule from ReversingLabs knows. The rules from Malpedia only know machine code, and many password stealers are written in .NET
- Look inside zip files and other archives
- Stop a program before it starts

Stage 3 works on the first and the third point.

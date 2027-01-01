# Stage 3: look into files

The rules from [stage 2](stage-2.md) only see what is in plain text. Most malware is packed, encrypted or in a ZIP file, so they miss a lot. Stage 3 looks at what is inside a file, and at how a program is built. But that's dangerous work, because every reader for a complicated format is a target. So this stage began with a [sandbox](sandbox.md).

## What happens to a file

```mermaid
flowchart LR
    ice["ICE opens the file,<br>and lends it to the worker"] --> worker
    subgraph worker ["In the sandbox"]
        rules["Rules"]
        program["Program: how is it built,<br>and what can it do?"]
        archive["ZIP file: unpack<br>every file in it"]
        shortcut["Shortcut: what<br>does it open?"]
        model["Learned model"]
        program --> model
        archive --> rules
        archive --> program
    end
    worker --> decide["ICE checks the answer, asks Windows<br>about the signature, and decides"]
```

| Part | What it does | Since |
| --- | --- | --- |
| [Sandbox](sandbox.md) | Only `ice-worker.exe` looks into files. If one of them takes it over, it can't read other files, use the internet or start a program | 0.2 |
| [Inside programs](inside-programs.md) | Reads a program in the same way as Windows, and not as the headers would like to have it | 0.2 |
| [Score](score.md) and [learned model](learned-model.md) | Warn about programs that nobody knows yet, and explain why | 0.2 |
| [ZIP files](zip-files.md) | Checks every file in an archive, and in the archives in there | 0.2 |
| [Shortcuts](startup.md#shortcuts) | Looks at the command, and at what is behind the end | 0.3 |

All of these readers are ICE's own code. A library would have been less work, but this project is also for learning how such things work. That has a price: nobody else has tried this code. So the sandbox, the fuzzers and the comparisons with other programs have to make up for it.

## Done?

The plan had three conditions for the end of this stage:

| Condition | Result |
| --- | --- |
| A fuzzer runs for 24 hours and finds no crash | Yes, in almost 8 billion tries |
| The reader for programs agrees with [pefile](https://github.com/erocarrera/pefile) on every program in `System32` | Yes, and on [more than 18,000](inside-programs.md#numbers) in all |
| The number of false alarms on harmless files is known | See below |

A fuzzer throws random and damaged data at a part of ICE, millions of times, and looks for input that leads to new places in the code. It runs with checks that notice every read behind the end of some memory. There is one for each part that reads something from others. [The workflow](../.github/workflows/fuzz.yml) **24-hour test** repeats the long run with two different tools, libFuzzer and [AFL++](https://aflplus.plus). One tool can find what the other one misses.

Each of these had 24 hours of processor time, half of it with each tool:

| What ICE reads | Tries with libFuzzer | Tries with AFL++ |
| --- | --- | --- |
| Programs | 17 million | 78 million |
| ZIP files | 5 million | 9 million |
| What is in them, with the usual method | 16 million | 68 million |
| The same with older methods | 62 million | 168 million |
| Shortcuts | 9 million | 350 million |
| Commands from the registry | 2 million | 102 million |
| Rules | 148 million | 378 million |
| What kind of file it is | 3.6 billion | 993 million |
| Messages between ICE and the worker | 362 million | 201 million |
| The list of clean files | 793 million | 389 million |

None of them led to a crash, needed longer than 20 seconds or took too much memory. But one number looked wrong: why are there so few tries with commands? It turned out that a single huge command could keep ICE busy for ten seconds. Now, it takes a tenth of a second at most.

## How much it finds

These numbers are for programs from a [dataset](https://huggingface.co/datasets/joyce8/EMBER2024) of files that people have sent to VirusTotal:

| | Malware with a warning | Harmless files with a warning |
| --- | --- | --- |
| Count suspicious signs, and guess how much each of them matters | 0.5% | |
| Count them, and measure how much each of them matters | 35% | One in 6,600 |
| Let a computer learn from 1.8 million programs | 65% | One in 13,500 |

[The learned model](learned-model.md#how-much-it-finds) explains what these numbers leave out. Above all, malware that no other scanner finds mostly gets past this one as well.

## False alarms

These files are harmless, so every report is a mistake:

| Files | Reports |
| --- | --- |
| 69,000 programs of Windows and of popular tools. The model knows them | None |
| 629 free programs that ICE had never seen, with 7,856 files | Two |
| 518 ZIP files from projects on GitHub, with 151,753 files in them | None |
| All programs on GitHub's Windows machine, packed into ZIP files: 60,216 files, 49.8 GB | None. At first, two rules were wrong, and they are gone |

ICE 0.2 also scanned a PC that somebody uses every day, with 535,037 files and 2.9 million more in archives. It called 46 files suspicious, and all of them had commands from attacks in them: write-ups about hacking, saved web pages and two scripts. Since then, a scan [puts such texts into one line](../README.md#rules).

## The attack that works

[Stage 2](stage-2.md#the-attack-that-works) ended with a harmless program that gets past the rules as soon as somebody packs it. Now, ICE warns about most packed programs that nobody has signed. But it warns because they look strange, and not because it knows what is in them. So an attacker still has two ways:

- **Build malware like a normal program.** Leave out everything strange, and the score stays low.
- **Let a harmless program do the work.** Python, PowerShell and many others run any script. The program is genuine, and only the script is bad.

Both work because ICE only looks at files. [Stage 4](startup.md) looks at what happens on the PC: what starts by itself, what scripts do when they run, and what is in the memory.

## What went wrong on the way

- **The first version of the score found 0.5% of the malware.** All of its numbers were guesses, and each of them sounded right. [How the points got here](score.md#how-the-points-got-here) tells the whole story.
- **ICE itself looked like malware.** Firefox blocked a test version, and a few scanners on VirusTotal warned about it. They don't say why. But ICE isn't signed, hardly anybody has it, and it's full of rules that describe malware. Now those are disguised in the program, and a signature has to come later.
- **Tests can agree with a mistake.** The reader for shortcuts and the helper that makes shortcuts for its tests had the same wrong number in them. All tests passed, and ICE couldn't read a single real shortcut. Comparing it with Windows showed that at once. That's why every reader here gets compared with a program from somebody else.

## What it can't do

- Look into RAR, 7z and disk images, or into files with a password
- Unpack a packed program, or look into the code of .NET programs
- Know what a program does. It can only say how it looks
